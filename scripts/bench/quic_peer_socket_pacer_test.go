// Diagnostic tests copied into a private quic-go source tree.
package quic

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/protocol"
)

func TestBlackwireSocketPacerConcurrentWritesAndLateWake(t *testing.T) {
	p := blackwireSocketPacer{spacing: 15 * time.Millisecond}
	var starts []time.Time
	send := func() error { starts = append(starts, time.Now()); return nil }
	var workers sync.WaitGroup
	for i := 0; i < 4; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if err := p.write([]byte{1}, 0, send); err != nil {
				t.Error(err)
			}
		}()
	}
	workers.Wait()
	for i := 1; i < len(starts); i++ {
		if starts[i].Sub(starts[i-1]) < p.spacing {
			t.Fatal("concurrent write bypassed spacing")
		}
	}
	time.Sleep(2 * p.spacing)
	if err := p.write([]byte{1}, 0, send); err != nil {
		t.Fatal(err)
	}
	if err := p.write([]byte{1}, 0, send); err != nil {
		t.Fatal(err)
	}
	if starts[5].Sub(starts[4]) < p.spacing {
		t.Fatal("late wake caught up with a burst")
	}
}

func TestBlackwireSocketPacerFailureAndGSO(t *testing.T) {
	p := blackwireSocketPacer{spacing: time.Second}
	failure := errors.New("write failed")
	if err := p.write([]byte{1}, 0, func() error { return failure }); err != failure {
		t.Fatal(err)
	}
	if !p.last.IsZero() {
		t.Fatal("failed write advanced spacing")
	}
	called := false
	if err := p.write([]byte{1}, 1, func() error { called = true; return nil }); err == nil || called {
		t.Fatal("GSO reached the socket")
	}
	if !p.last.IsZero() {
		t.Fatal("rejected GSO advanced spacing")
	}
	if err := p.write([]byte{1}, 0, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if p.last.IsZero() {
		t.Fatal("successful write did not advance spacing")
	}
}

type blackwireTestSendConn struct {
	sendConn
	pacer  blackwireSocketPacer
	writes int
}

func (c *blackwireTestSendConn) Write(data []byte, gso uint16, _ protocol.ECN) error {
	return c.pacer.write(data, gso, func() error { c.writes++; return nil })
}

func TestBlackwireSocketPacerBoundedQueueCloseDrains(t *testing.T) {
	conn := &blackwireTestSendConn{pacer: blackwireSocketPacer{spacing: 3 * time.Millisecond}}
	q := newSendQueue(conn)
	for i := 0; i < sendQueueCapacity; i++ {
		buffer := getPacketBuffer()
		buffer.Data = append(buffer.Data, byte(i))
		q.Send(buffer, 0, protocol.ECNUnsupported)
	}
	if !q.WouldBlock() {
		t.Fatal("existing queue bound was lost")
	}
	done := make(chan error, 1)
	go func() { done <- q.Run() }()
	closed := make(chan struct{})
	go func() { q.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("paced close never completed")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if conn.writes != sendQueueCapacity {
		t.Fatal("close lost queued ciphertext")
	}
}
