//! Bounded, stateless QUIC v1/v2 client Initial sniffing (RFC 9001/9369).
//! No plaintext is trusted until Initial AEAD authentication succeeds.
use super::SniffResult;
use aws_lc_rs::aead::{
    self,
    quic::{HeaderProtectionKey, AES_128},
};
use hkdf::Hkdf;
use sha2::Sha256;
const MAX_CRYPTO: usize = 16384;
const MAX_PACKETS: usize = 8;
const V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];
fn varint(data: &[u8], pos: &mut usize) -> Option<usize> {
    let first = *data.get(*pos)?;
    let length = 1usize << (first >> 6);
    let bytes = data.get(*pos..pos.checked_add(length)?)?;
    let mut value = u64::from(first & 63);
    for byte in &bytes[1..] {
        value = (value << 8) | u64::from(*byte);
    }
    *pos += length;
    usize::try_from(value).ok()
}
fn expand(secret: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) -> Option<()> {
    let mut info = Vec::from((out.len() as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    secret.expand(&info, out).ok()
}
struct Initial {
    plaintext: Vec<u8>,
    used: usize,
    dcid: Vec<u8>,
}
fn decrypt(data: &[u8]) -> Option<Initial> {
    let first = *data.first()?;
    if first & 0xc0 != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes(data.get(1..5)?.try_into().ok()?);
    let (salt, key_label, iv_label, hp_label, kind) = match version {
        1 => (
            &V1_SALT,
            b"quic key".as_slice(),
            b"quic iv".as_slice(),
            b"quic hp".as_slice(),
            0,
        ),
        0x6b3343cf => (
            &V2_SALT,
            b"quicv2 key".as_slice(),
            b"quicv2 iv".as_slice(),
            b"quicv2 hp".as_slice(),
            1,
        ),
        _ => return None,
    };
    if (first >> 4) & 3 != kind {
        return None;
    }
    let dcid_len = usize::from(*data.get(5)?);
    if dcid_len > 20 {
        return None;
    }
    let dcid = data.get(6..6 + dcid_len)?;
    let mut pos = 6 + dcid_len;
    let scid_len = usize::from(*data.get(pos)?);
    if scid_len > 20 {
        return None;
    }
    pos = pos.checked_add(1 + scid_len)?;
    data.get(..pos)?;
    let token_len = varint(data, &mut pos)?;
    pos = pos.checked_add(token_len)?;
    let length = varint(data, &mut pos)?;
    let end = pos.checked_add(length)?;
    let protected = data.get(..end)?;
    let mut client = [0; 32];
    expand(
        &Hkdf::<Sha256>::new(Some(salt), dcid),
        b"client in",
        &mut client,
    )?;
    let secret = Hkdf::<Sha256>::from_prk(&client).ok()?;
    let (mut key, mut iv, mut hp) = ([0; 16], [0; 12], [0; 16]);
    expand(&secret, key_label, &mut key)?;
    expand(&secret, iv_label, &mut iv)?;
    expand(&secret, hp_label, &mut hp)?;
    let mask = HeaderProtectionKey::new(&AES_128, &hp)
        .ok()?
        .new_mask(protected.get(pos + 4..pos + 20)?)
        .ok()?;
    let unmasked = first ^ (mask[0] & 0x0f);
    if unmasked & 0x0c != 0 {
        return None;
    }
    let pn_len = usize::from((unmasked & 3) + 1);
    let mut header = protected.get(..pos + pn_len)?.to_vec();
    header[0] = unmasked;
    let mut pn = 0u64;
    for i in 0..pn_len {
        header[pos + i] ^= mask[i + 1];
        pn = (pn << 8) | u64::from(header[pos + i]);
    }
    for (byte, pn_byte) in iv[4..].iter_mut().zip(pn.to_be_bytes()) {
        *byte ^= pn_byte;
    }
    let mut body = protected.get(pos + pn_len..)?.to_vec();
    let cipher = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &key).ok()?);
    let len = cipher
        .open_in_place(
            aead::Nonce::assume_unique_for_key(iv),
            aead::Aad::from(&header),
            &mut body,
        )
        .ok()?
        .len();
    body.truncate(len);
    Some(Initial {
        plaintext: body,
        used: end,
        dcid: dcid.to_vec(),
    })
}
fn crypto_frames(data: &[u8], crypto: &mut [u8], present: &mut [bool]) -> Option<()> {
    let mut pos = 0;
    while pos < data.len() {
        match varint(data, &mut pos)? {
            0 | 1 => {} // PADDING / PING
            2 | 3 => {
                let ecn = data[pos - 1] == 3;
                varint(data, &mut pos)?;
                varint(data, &mut pos)?;
                let ranges = varint(data, &mut pos)?;
                if ranges > 256 {
                    return None;
                }
                varint(data, &mut pos)?;
                for _ in 0..ranges {
                    varint(data, &mut pos)?;
                    varint(data, &mut pos)?;
                }
                if ecn {
                    for _ in 0..3 {
                        varint(data, &mut pos)?;
                    }
                }
            }
            6 => {
                let offset = varint(data, &mut pos)?;
                let length = varint(data, &mut pos)?;
                let end = offset.checked_add(length)?;
                if end > MAX_CRYPTO {
                    return None;
                }
                let bytes = data.get(pos..pos.checked_add(length)?)?;
                for (index, byte) in (offset..end).zip(bytes) {
                    if present[index] && crypto[index] != *byte {
                        return None;
                    }
                    crypto[index] = *byte;
                    present[index] = true;
                }
                pos += length;
            }
            _ => return None, // No application/unknown frames are interpreted.
        }
    }
    Some(())
}
pub(super) fn sniff(data: &[u8]) -> Option<SniffResult> {
    if data.len() > 65535 {
        return None;
    }
    let first = decrypt(data)?;
    let dcid = first.dcid.clone();
    let mut crypto = vec![0; MAX_CRYPTO];
    let mut present = vec![false; MAX_CRYPTO];
    crypto_frames(&first.plaintext, &mut crypto, &mut present)?;
    let mut pos = first.used;
    for _ in 1..MAX_PACKETS {
        if pos >= data.len() {
            break;
        }
        let Some(next) = decrypt(&data[pos..]) else {
            break;
        };
        if next.dcid != dcid {
            break;
        }
        crypto_frames(&next.plaintext, &mut crypto, &mut present)?;
        pos += next.used;
    }
    let mut result = SniffResult {
        protocol: Some("quic".into()),
        domain: None,
    };
    if crypto[0] != 1 || !present[..4].iter().all(|value| *value) {
        return Some(result);
    }
    let length = 4
        + ((usize::from(crypto[1]) << 16) | (usize::from(crypto[2]) << 8) | usize::from(crypto[3]));
    if length > MAX_CRYPTO || !present[..length].iter().all(|value| *value) {
        return Some(result);
    }
    let mut record = vec![22, 3, 3, (length >> 8) as u8, length as u8];
    record.extend_from_slice(&crypto[..length]);
    result.domain = super::tls_sni(&record);
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn vector(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
            .collect()
    }
    #[test]
    fn published_v1_and_v2_client_initials_authenticate_and_extract_sni() {
        for text in [
            include_str!("testdata/rfc9001-client-initial.hex"),
            include_str!("testdata/rfc9369-client-initial.hex"),
        ] {
            let mut packet = vector(text);
            let result = sniff(&packet).unwrap();
            assert_eq!(result.protocol.as_deref(), Some("quic"));
            assert_eq!(result.domain.as_deref(), Some("example.com"));
            for len in [0, 1, 5, 20, 100, packet.len() - 1] {
                assert!(sniff(&packet[..len]).is_none());
            }
            let last = packet.len() - 1;
            packet[last] ^= 1;
            assert!(sniff(&packet).is_none());
        }
    }
    #[test]
    fn datagram_configuration_guards_and_route_only_preserve_destination() {
        let packet = vector(include_str!("testdata/rfc9001-client-initial.hex"));
        let mut config = blackwire_config::schema::SniffingConfig {
            enabled: true,
            dest_override: vec!["quic".into()],
            ..Default::default()
        };
        let result = crate::sniff::analyze_datagram(&packet, &config);
        let destination = blackwire_common::Address::Ipv4("192.0.2.1".parse().unwrap(), 443);
        assert_eq!(
            crate::sniff::apply_dest_override(destination.clone(), &result, &config),
            blackwire_common::Address::Domain("example.com".into(), 443)
        );
        config.route_only = true;
        assert_eq!(
            crate::sniff::apply_dest_override(destination.clone(), &result, &config),
            destination
        );
        config.metadata_only = true;
        assert!(crate::sniff::analyze_datagram(&packet, &config)
            .protocol
            .is_none());
        config.metadata_only = false;
        config.enabled = false;
        assert!(crate::sniff::analyze_datagram(&packet, &config)
            .protocol
            .is_none());
        config.enabled = true;
        config.dest_override = vec!["tls".into()];
        assert!(crate::sniff::analyze_datagram(&packet, &config)
            .protocol
            .is_none());
    }
    #[test]
    fn crypto_offsets_conflicts_and_ack_ranges_are_bounded() {
        let mut data = vec![0; MAX_CRYPTO];
        let mut present = vec![false; MAX_CRYPTO];
        assert!(crypto_frames(&[6, 0, 2, 1, 2], &mut data, &mut present).is_some());
        assert!(crypto_frames(&[6, 0, 2, 1, 3], &mut data, &mut present).is_none());
        assert!(crypto_frames(&[6, 0x80, 0, 0x40, 0, 1, 1], &mut data, &mut present).is_none());
        assert!(crypto_frames(&[2, 0, 0, 0x41, 1, 0], &mut data, &mut present).is_none());
    }
    #[test]
    fn random_or_unsupported_packets_do_not_create_metadata() {
        for size in 0..1300 {
            assert!(sniff(&vec![0xff; size]).is_none());
        }
        let mut packet = vector(include_str!("testdata/rfc9001-client-initial.hex"));
        packet[4] = 2;
        assert!(sniff(&packet).is_none());
    }
}
