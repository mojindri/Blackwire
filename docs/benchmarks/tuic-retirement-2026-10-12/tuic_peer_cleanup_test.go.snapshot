package tuic

import (
    "context"
    "crypto/ecdsa"
    "crypto/elliptic"
    "crypto/rand"
    "crypto/tls"
    "crypto/x509"
    "math/big"
    "net"
    "testing"
    "time"

    quic "github.com/sagernet/quic-go"
    "github.com/sagernet/sing/common/buf"
    M "github.com/sagernet/sing/common/metadata"
    N "github.com/sagernet/sing/common/network"
)

type cleanupHandler struct { packets chan N.PacketConn }
func (h *cleanupHandler) NewConnectionEx(_ context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) { conn.Close() }
func (h *cleanupHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) { h.packets <- conn }

func TestCleanupUsesOriginalSessionAfterMessagePoolReuse(t *testing.T) {
    ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
    defer cancel()
    key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
    if err != nil { t.Fatal(err) }
    template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
    cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
    if err != nil { t.Fatal(err) }
    listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
        Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: key}}, NextProtos: []string{"h3"},
    }, nil)
    if err != nil { t.Fatal(err) }
    defer listener.Close()
    accepted := make(chan *quic.Conn, 1)
    go func() { peer, err := listener.Accept(ctx); if err == nil { accepted <- peer } }()
    client, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, nil)
    if err != nil { t.Fatal(err) }
    defer client.CloseWithError(0, "test done")
    var peer *quic.Conn
    select { case peer = <-accepted: case <-ctx.Done(): t.Fatal(ctx.Err()) }
    defer peer.CloseWithError(0, "test done")
    handler := &cleanupHandler{packets: make(chan N.PacketConn, 1)}
    session := &serverSession[string]{
        Service: &Service[string]{handler: handler, udpTimeout: time.Minute}, ctx: ctx,
        quicConn: peer, authUser: "test", udpConnMap: make(map[uint16]*udpPacketConn),
    }
    other := newUDPPacketConn(ctx, peer, false, true, func(){})
    defer other.Close()
    session.udpConnMap[23] = other
    message := allocMessage()
    message.sessionID, message.fragmentTotal = 17, 1
    message.data = buf.NewSize(1)
    message.data.WriteByte(0x42)
    session.handleUDPMessage(message, false)
    var conn N.PacketConn
    select { case conn = <-handler.packets: case <-ctx.Done(): t.Fatal(ctx.Err()) }
    buffer := buf.NewSize(16)
    defer buffer.Release()
    if _, err = conn.ReadPacket(buffer); err != nil { t.Fatal(err) }
    if message.referenced { t.Fatal("fixture did not release the pooled message") }
    // The message object now belongs to the pool. Simulate another association
    // reusing it before the first connection's asynchronous cleanup callback.
    message.sessionID = 23
    if err = conn.Close(); err != nil { t.Fatal(err) }
    session.udpAccess.RLock()
    _, originalPresent := session.udpConnMap[17]
    remainingOther := session.udpConnMap[23]
    session.udpAccess.RUnlock()
    if originalPresent || remainingOther != other {
        t.Fatalf("pooled message changed cleanup identity: original present=%v, unrelated present=%v", originalPresent, remainingOther == other)
    }
}
