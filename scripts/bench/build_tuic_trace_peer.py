#!/usr/bin/env python3
"""Build pinned sing-box with TUIC receive-stage logging in isolated source copies."""
import argparse
import json
import os
import shutil
import subprocess
from pathlib import Path


def replace(path, old, new, count=1):
    text = path.read_text()
    if text.count(old) != count:
        raise RuntimeError(f"unexpected pinned source: {path}: {old!r}")
    path.write_text(text.replace(old, new))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--time-threshold", type=float, choices=(1.125, 2.0), default=1.125,
                        help="private peer loss threshold experiment; CUBIC algorithm unchanged")
    parser.add_argument("--packet-threshold", type=int, choices=(3, 8, 16), default=3,
                        help="private peer packet reordering threshold; production defaults unchanged")
    parser.add_argument("--reply-spacing-ms", type=int, choices=(0, 2, 5), default=0,
                        help="private bounded DATAGRAM dequeue pacing; ACK/control packets unchanged")
    parser.add_argument("--packet-spacing-ms", type=int, choices=(0, 2, 5), default=None,
                        help="private encrypted socket write pacing, including ACK/control; zero traces an unpaced control")
    parser.add_argument("--scheduler-spacing-ms", type=int, choices=(0, 2, 5), default=None,
                        help="private ordinary application packet pacing through QUIC SendMode; ACK/PTO bypass")
    args = parser.parse_args()
    if args.scheduler_spacing_ms is not None:
        if args.packet_spacing_ms not in (None, 0):
            parser.error("scheduler pacing requires unpaced socket tracing")
        args.packet_spacing_ms = 0
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    manifest = {}
    for name, version in (("sing-box", "v1.13.13"), ("sing-quic", "v0.6.1"),
                          ("quic-go", "v0.59.0-sing-box-mod.4")):
        module = json.loads(subprocess.check_output(["go", "mod", "download", "-json",
                                                    f"github.com/sagernet/{name}@{version}"], text=True))
        manifest[name] = module
        shutil.copytree(module["Dir"], root / name)
        for directory, _dirs, files in os.walk(root / name):
            Path(directory).chmod(0o755)
            for filename in files:
                (Path(directory) / filename).chmod(0o644)
    tuic = root / "sing-quic/tuic"
    (tuic / "blackwire_trace.go").write_text('''package tuic
import ("encoding/json"; "encoding/hex"; "fmt"; "os"; "time")
func traceUDP(stage string, m *udpMessage) {
    data, _ := json.Marshal(map[string]any{"stage":stage,"assoc":m.sessionID,
        "packet":m.packetID,"fragment":m.fragmentID,"total":m.fragmentTotal,
        "bytes":m.data.Len(),"tag":hex.EncodeToString(m.data.Bytes()[:min(8,m.data.Len())]),"time_ns":time.Now().UnixNano()})
    fmt.Fprintf(os.Stderr, "BW_TRACE %s\\n", data)
}
''')
    replace(tuic / "service_packet.go", "s.handleUDPMessage(message, false)",
            'traceUDP("fragment", message)\n\t\ts.handleUDPMessage(message, false)')
    replace(tuic / "packet.go", "if message.fragmentTotal <= 1 {\n\t\tselect {",
            'if message.fragmentTotal <= 1 {\n\t\ttraceUDP("assembled", message)\n\t\tselect {')
    replace(tuic / "packet.go", "if newMessage != nil {\n\t\t\tselect {",
            'if newMessage != nil {\n\t\t\ttraceUDP("assembled", newMessage)\n\t\t\tselect {')
    replace(tuic / "packet.go", "case c.data <- message:\n\t\tdefault:",
            'case c.data <- message:\n\t\tdefault:\n\t\t\ttraceUDP("channel_drop", message)')
    replace(tuic / "packet.go", "case c.data <- newMessage:\n\t\t\tdefault:",
            'case c.data <- newMessage:\n\t\t\tdefault:\n\t\t\t\ttraceUDP("channel_drop", newMessage)')
    for filename, variable in (("packet.go", "p"), ("packet.go", "pkt"), ("packet_wait.go", "p")):
        replace(tuic / filename, f"case {variable} := <-c.data:",
                f'case {variable} := <-c.data:\n\t\ttraceUDP("delivered", {variable})')
    replace(tuic / "packet.go", 'defer message.releaseMessage()\n\tvar err error',
            'defer message.releaseMessage()\n\ttraceUDP("reply_created", message)\n\tvar err error')
    replace(tuic / "packet.go", 'if !c.udpStream && len(p) > c.udpMTU-message.headerSize() {',
            'traceUDP("reply_created", message)\n\tif !c.udpStream && len(p) > c.udpMTU-message.headerSize() {')
    replace(tuic / "packet.go", 'err := c.quicConn.SendDatagram(buffer.Bytes())',
            '''traceUDP("reply_fragment_start", message)
        err := c.quicConn.SendDatagram(buffer.Bytes())
        if err == nil { traceUDP("reply_fragment_accepted", message) } else { traceUDP("reply_fragment_failed", message) }''')
    subprocess.run(["gofmt", "-w", str(tuic)], check=True)
    history = root / "quic-go/internal/ackhandler/received_packet_history.go"
    replace(history, 'import (', 'import (\n\t"fmt"\n\t"os"\n\t"time"')
    replace(history,
            'func (h *receivedPacketHistory) IsPotentiallyDuplicate(p protocol.PacketNumber) bool {',
            '''func (h *receivedPacketHistory) IsPotentiallyDuplicate(p protocol.PacketNumber) bool {
    fmt.Fprintf(os.Stderr, "BW_QUIC {\\"stage\\":\\"history_check\\",\\"history\\":\\"%p\\",\\"packet\\":%d,\\"floor\\":%d,\\"time_ns\\":%d}\\n", h, p, h.deletedBelow, time.Now().UnixNano())''')
    replace(history, 'if p < h.deletedBelow {\n\t\treturn true',
            '''if p < h.deletedBelow {
    fmt.Fprintf(os.Stderr, "BW_QUIC {\\"stage\\":\\"below_history_floor\\",\\"history\\":\\"%p\\",\\"packet\\":%d,\\"floor\\":%d,\\"time_ns\\":%d}\\n", h, p, h.deletedBelow, time.Now().UnixNano())
        return true''')
    subprocess.run(["gofmt", "-w", str(history)], check=True)
    queue = root / "quic-go/datagram_queue.go"
    replace(queue, 'import (', 'import (\n\t"crypto/sha256"\n\t"fmt"\n\t"os"\n\t"time"')
    replace(queue, 'h.sendQueue.PushBack(f)', '''h.sendQueue.PushBack(f)
            fmt.Fprintf(os.Stderr, "BW_QUIC {\\"stage\\":\\"reply_queued\\",\\"hash\\":\\"%x\\",\\"header\\":\\"%x\\",\\"time_ns\\":%d}\\n", sha256.Sum256(f.Data), f.Data[:min(8,len(f.Data))], time.Now().UnixNano())''')
    replace(queue, '_ = h.sendQueue.PopFront()', '''f := h.sendQueue.PopFront()
    fmt.Fprintf(os.Stderr, "BW_QUIC {\\"stage\\":\\"reply_packed\\",\\"hash\\":\\"%x\\",\\"header\\":\\"%x\\",\\"time_ns\\":%d}\\n", sha256.Sum256(f.Data), f.Data[:min(8,len(f.Data))], time.Now().UnixNano())''')
    subprocess.run(["gofmt", "-w", str(queue)], check=True)
    if args.reply_spacing_ms:
        replace(queue, 'sendMx    sync.Mutex', 'replyNext time.Time\n\treplyWake *time.Timer\n\tsendMx    sync.Mutex')
        replace(queue, 'return h.sendQueue.PeekFront()', '''select { case <-h.closed: return nil; default: }
    if delay := time.Until(h.replyNext); delay > 0 {
        if h.replyWake == nil {
            h.replyWake = time.AfterFunc(delay, func() {
                h.sendMx.Lock()
                h.replyWake = nil
                select { case <-h.closed: h.sendMx.Unlock(); return; default: }
                h.sendMx.Unlock()
                h.hasData()
            })
        }
        return nil
    }
    return h.sendQueue.PeekFront()''')
        replace(queue, 'f := h.sendQueue.PopFront()',
                f'''f := h.sendQueue.PopFront()
    h.replyNext = time.Now().Add({args.reply_spacing_ms} * time.Millisecond)
    fmt.Fprintf(os.Stderr, "BW_PACER {{\\\"queue\\\":\\\"%p\\\",\\\"time_ns\\\":%d}}\\n", h, time.Now().UnixNano())''')
        replace(queue, 'close(h.closed)', '''close(h.closed)
    h.sendMx.Lock()
    if h.replyWake != nil { h.replyWake.Stop(); h.replyWake = nil }
    h.sendMx.Unlock()''')
        shutil.copyfile(Path(__file__).with_name("quic_reply_pacer_test.go"),
                        root / "quic-go/blackwire_reply_pacer_test.go")
        subprocess.run(["gofmt", "-w", str(queue), str(root / "quic-go/blackwire_reply_pacer_test.go")], check=True)
    replace(queue, 'data := make([]byte, len(f.Data))', '''fmt.Fprintf(os.Stderr, "BW_QUIC {\\"stage\\":\\"request_frame\\",\\"header\\":\\"%x\\",\\"time_ns\\":%d}\\n", f.Data[:min(8,len(f.Data))], time.Now().UnixNano())
    data := make([]byte, len(f.Data))''')
    subprocess.run(["gofmt", "-w", str(queue)], check=True)
    connection = root / "quic-go/connection.go"
    replace(connection, '"crypto/tls"', '"crypto/tls"\n\t"crypto/sha256"\n\t"os"')
    replace(connection, 'pn, pnLen, keyPhase, data, err := c.unpacker.UnpackShortHeader(p.rcvTime, p.data)', '''cipherHash := sha256.Sum256(p.data)
    fmt.Fprintf(os.Stderr, "BW_QUIC {\\"stage\\":\\"packet_start\\",\\"hash\\":\\"%x\\",\\"time_ns\\":%d}\\n", cipherHash, time.Now().UnixNano())
    defer func() { fmt.Fprintf(os.Stderr, "BW_QUIC {\\"stage\\":\\"packet_end\\",\\"hash\\":\\"%x\\",\\"time_ns\\":%d}\\n", cipherHash, time.Now().UnixNano()) }()
    pn, pnLen, keyPhase, data, err := c.unpacker.UnpackShortHeader(p.rcvTime, p.data)''')
    subprocess.run(["gofmt", "-w", str(connection)], check=True)
    (root / "quic-go/blackwire_packet_trace.go").write_text('''package quic
import ("crypto/sha256"; "encoding/json"; "fmt"; "os"; "time")
func (c *Conn) tracePackedPacket(p shortHeaderPacket, data []byte) {
    event, _ := json.Marshal(map[string]any{"stage":"packet_packed", "handler":fmt.Sprintf("%p", c.sentPacketHandler),
        "space":"1-RTT", "packet":p.PacketNumber, "hash":fmt.Sprintf("%x", sha256.Sum256(data)),
        "bytes":len(data), "ack_eliciting":p.IsAckEliciting(), "path_probe":p.IsPathProbePacket,
        "mtu_probe":p.IsPathMTUProbePacket, "time_ns":time.Now().UnixNano()})
    fmt.Fprintf(os.Stderr, "BW_PEER %s\\n", event)
}
''')
    replace(connection, 'size := buf.Len() - startLen',
            'size := buf.Len() - startLen\n\tc.tracePackedPacket(p, buf.Data[int(startLen):])')
    replace(connection, 'c.logShortHeaderPacket(p, ecn, buf.Len())',
            'c.tracePackedPacket(p, buf.Data)\n\tc.logShortHeaderPacket(p, ecn, buf.Len())', count=2)
    replace(connection, 'if p := packet.shortHdrPacket; p != nil {\n\t\tif c.firstAckElicitingPacketAfterIdleSentTime',
            'if p := packet.shortHdrPacket; p != nil {\n\tc.tracePackedPacket(*p, packet.buffer.Data[len(packet.buffer.Data)-int(p.Length):])\n\t\tif c.firstAckElicitingPacketAfterIdleSentTime')
    subprocess.run(["gofmt", "-w", str(connection), str(root / "quic-go/blackwire_packet_trace.go")], check=True)
    ack = root / "quic-go/internal/ackhandler"
    (ack / "blackwire_trace.go").write_text('''package ackhandler
import ("encoding/json"; "fmt"; "os"; "time")
func (h *sentPacketHandler) tracePeer(stage string, fields map[string]any) {
    fields["stage"] = stage
    fields["handler"] = fmt.Sprintf("%p", h)
    fields["time_ns"] = time.Now().UnixNano()
    data, _ := json.Marshal(fields)
    fmt.Fprintf(os.Stderr, "BW_PEER %s\\n", data)
}
''')
    sent = ack / "sent_packet_handler.go"
    if args.time_threshold != 1.125:
        replace(sent, 'timeThreshold = 9.0 / 8', f'timeThreshold = {args.time_threshold}')
    if args.packet_threshold != 3:
        replace(sent, 'packetThreshold = 3', f'packetThreshold = {args.packet_threshold}')
    replace(sent, '\tlargestAcked := ack.LargestAcked()\n\tif largestAcked > pnSpace.largestSent {', '''\tlargestAcked := ack.LargestAcked()
    h.tracePeer("ack", map[string]any{"space":fmt.Sprint(encLevel), "largest":largestAcked, "ack_delay_us":ack.DelayTime.Microseconds(), "cwnd":h.getCongestionControl().GetCongestionWindow(), "in_flight":h.bytesInFlight})
    if largestAcked > pnSpace.largestSent {''')
    replace(sent, 'h.rttStats.UpdateRTT(rcvTime.Sub(p.SendTime), ackDelay)', '''h.rttStats.UpdateRTT(rcvTime.Sub(p.SendTime), ackDelay)
                h.tracePeer("rtt_sample", map[string]any{"space":fmt.Sprint(encLevel), "sample_us":rcvTime.Sub(p.SendTime).Microseconds(), "ack_delay_us":ackDelay.Microseconds(), "latest_us":h.rttStats.LatestRTT().Microseconds(), "smoothed_us":h.rttStats.SmoothedRTT().Microseconds()})''')
    replace(sent, 'h.detectLostPackets(rcvTime, encLevel)', 'h.detectLostPackets(rcvTime, encLevel, true)')
    replace(sent, 'h.detectLostPackets(now, encLevel)', 'h.detectLostPackets(now, encLevel, false)')
    replace(sent, 'detectLostPackets(now monotime.Time, encLevel protocol.EncryptionLevel) {',
            'detectLostPackets(now monotime.Time, encLevel protocol.EncryptionLevel, dueToAck bool) {')
    replace(sent, '\t\tif packetLost {', '''        if packetLost {
            h.tracePeer("packet_lost", map[string]any{"space":fmt.Sprint(encLevel), "packet":pn, "largest":pnSpace.largestAcked,
                "gap":pnSpace.history.Difference(pnSpace.largestAcked, pn), "age_us":now.Sub(p.SendTime).Microseconds(), "loss_delay_us":lossDelay.Microseconds(),
                "time_lost":!p.SendTime.After(lostSendTime), "packet_lost":pnSpace.history.Difference(pnSpace.largestAcked,pn)>=packetThreshold,
                "due_to_ack":dueToAck, "ack_eliciting":p.IsAckEliciting(), "path_probe":p.isPathProbePacket, "mtu_probe":p.IsPathMTUProbePacket})''')
    replace(sent, 'cc.OnCongestionEvent(pn, p.Length, priorInFlight)', '''before := cc.GetCongestionWindow()
                    cc.OnCongestionEvent(pn, p.Length, priorInFlight)
                    h.tracePeer("congestion_event", map[string]any{"space":fmt.Sprint(encLevel), "packet":pn, "cwnd_before":before, "cwnd_after":cc.GetCongestionWindow(), "in_flight":h.bytesInFlight})''')
    replace(sent, 'spuriousLosses = append(spuriousLosses, pn)', '''h.tracePeer("spurious_loss", map[string]any{"space":"1-RTT", "packet":pn, "gap":packetReordering, "age_us":timeReordering.Microseconds()})
            spuriousLosses = append(spuriousLosses, pn)''')
    replace(sent, '\t\treturn SendAck\n\t}\n\tif numTrackedPackets >= protocol.MaxOutstandingSentPackets {', '''        h.tracePeer("congestion_blocked", map[string]any{"cwnd":cc.GetCongestionWindow(), "in_flight":h.bytesInFlight})
        return SendAck
    }
    if numTrackedPackets >= protocol.MaxOutstandingSentPackets {''')
    subprocess.run(["gofmt", "-w", str(ack / "blackwire_trace.go"), str(sent)], check=True)
    if args.scheduler_spacing_ms is not None:
        replace(sent, 'type sentPacketHandler struct {',
                'type sentPacketHandler struct {\n\tblackwirePacer blackwireSchedulerPacer')
        replace(sent, 'func (h *sentPacketHandler) SendMode(now monotime.Time) SendMode {', '''func (h *sentPacketHandler) SendMode(now monotime.Time) SendMode {
    return h.blackwirePacer.mode(h.blackwireUnpacedSendMode(now), now)
}
func (h *sentPacketHandler) blackwireUnpacedSendMode(now monotime.Time) SendMode {''')
        replace(sent, 'return h.getCongestionControl().TimeUntilSend(h.bytesInFlight)',
                'return h.blackwirePacer.deadline(h.getCongestionControl().TimeUntilSend(h.bytesInFlight), monotime.Now())')
        replace(sent, 'isAckEliciting := p.IsAckEliciting()', '''isAckEliciting := p.IsAckEliciting()
    if blackwireSchedulerEligible(encLevel, isAckEliciting, isPathMTUProbePacket, isPathProbePacket, h.numProbesToSend > 0) {
        admitted := monotime.Now()
        h.blackwirePacer.sent(admitted)
        h.tracePeer("scheduler_sent", map[string]any{"packet":pn,"space":fmt.Sprint(encLevel),
            "admitted_mono":int64(admitted),"deadline_mono":int64(h.blackwirePacer.next)})
    }''')
        template = Path(__file__).with_name("quic_peer_scheduler_pacer.go").read_text()
        (ack / "blackwire_scheduler_pacer.go").write_text(template.replace("__SPACING_MS__", str(args.scheduler_spacing_ms)))
        shutil.copyfile(Path(__file__).with_name("quic_peer_scheduler_pacer_test.go"), ack / "blackwire_scheduler_pacer_test.go")
        subprocess.run(["gofmt", "-w", str(sent), str(ack / "blackwire_scheduler_pacer.go"),
                        str(ack / "blackwire_scheduler_pacer_test.go")], check=True)
    if args.packet_spacing_ms is not None:
        socket = root / "quic-go/send_conn.go"
        replace(socket, 'type sconn struct {', 'type sconn struct {\n\tblackwirePacer blackwireSocketPacer')
        replace(socket, '"sync/atomic"', '"sync/atomic"\n\t"time"')
        replace(socket, 'rawConn:   c,',
                f'rawConn: c,\n\t\tblackwirePacer: blackwireSocketPacer{{spacing: {args.packet_spacing_ms} * time.Millisecond}},')
        replace(socket, 'func (c *sconn) Write(p []byte, gsoSize uint16, ecn protocol.ECN) error {', '''func (c *sconn) Write(p []byte, gsoSize uint16, ecn protocol.ECN) error {
    return c.blackwirePacer.write(p, gsoSize, func() error { return c.blackwireUnpacedWrite(p, gsoSize, ecn) })
}
func (c *sconn) blackwireUnpacedWrite(p []byte, gsoSize uint16, ecn protocol.ECN) error {''')
        replace(socket, 'capabilities := c.rawConn.capabilities()',
                'capabilities := c.rawConn.capabilities()\n\tcapabilities.GSO = false // diagnostic: one ciphertext datagram per write')
        replace(socket, '_, err := c.WritePacket(b, addr, nil, 0, protocol.ECNUnsupported)', '''start := time.Now().UnixNano()
    _, err := c.WritePacket(b, addr, nil, 0, protocol.ECNUnsupported)
    c.blackwirePacer.trace("path_probe", b, start, err)''')
        for source, target in (("quic_peer_socket_pacer.go", "blackwire_socket_pacer.go"),
                               ("quic_peer_socket_pacer_test.go", "blackwire_socket_pacer_test.go")):
            shutil.copyfile(Path(__file__).with_name(source), root / "quic-go" / target)
        subprocess.run(["gofmt", "-w", str(socket), str(root / "quic-go/blackwire_socket_pacer.go"),
                        str(root / "quic-go/blackwire_socket_pacer_test.go")], check=True)
    subprocess.run(["go", "mod", "edit", f"-replace=github.com/sagernet/sing-quic={root / 'sing-quic'}"],
                   cwd=root / "sing-box", check=True)
    subprocess.run(["go", "mod", "edit", f"-replace=github.com/sagernet/quic-go={root / 'quic-go'}"],
                   cwd=root / "sing-box", check=True)
    subprocess.run(["go", "build", "-mod=mod", "-tags", "with_quic", "-ldflags",
                    "-X github.com/sagernet/sing-box/constant.Version=1.13.13-blackwire-trace",
                    "-o", str(root / "sing-box-trace"), "./cmd/sing-box"], cwd=root / "sing-box", check=True)
    # Record the version selected by sing-box, which can exceed sing-quic's minimum.
    manifest["quic-go-selected"] = json.loads(subprocess.check_output(
        ["go", "list", "-m", "-json", "github.com/sagernet/quic-go"],
        cwd=root / "sing-box", text=True))
    manifest["peer_time_threshold"] = args.time_threshold
    manifest["peer_packet_threshold"] = args.packet_threshold
    manifest["reply_dequeue_spacing_ms"] = args.reply_spacing_ms
    manifest["peer_packet_spacing_ms"] = args.packet_spacing_ms
    manifest["peer_scheduler_spacing_ms"] = args.scheduler_spacing_ms
    manifest["peer_gso_disabled"] = args.packet_spacing_ms is not None
    manifest["ciphertext_packet_numbers"] = True
    (root / "sources.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(root / "sing-box-trace")


if __name__ == "__main__":
    main()
