// Copied only into an isolated quic-go diagnostic build.
package quic

import (
	"errors"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/wire"
)

func TestBlackwireReplyPacerWakeAndClose(t *testing.T) {
	wakes := make(chan struct{}, 16)
	q := newDatagramQueue(func() { wakes <- struct{}{} }, utils.DefaultLogger)
	for i := 0; i < 2; i++ {
		if err := q.Add(&wire.DatagramFrame{Data: []byte{byte(i)}}); err != nil {
			t.Fatal(err)
		}
		<-wakes
	}
	if q.Peek() == nil {
		t.Fatal("first frame blocked")
	}
	q.Pop()
	// Use a generous controlled wait to test wake replacement independent of
	// machine scheduling or the selected experimental spacing.
	q.sendMx.Lock()
	q.replyNext = time.Now().Add(30 * time.Millisecond)
	q.sendMx.Unlock()
	if q.Peek() != nil {
		t.Fatal("spacing bypassed")
	}
	if q.Peek() != nil {
		t.Fatal("repeated peek bypassed spacing")
	}
	select {
	case <-wakes:
	case <-time.After(time.Second):
		t.Fatal("lost timer wake")
	}
	if q.Peek() == nil {
		t.Fatal("second frame never released")
	}
	q.Pop()
	if err := q.Add(&wire.DatagramFrame{Data: []byte{2}}); err != nil {
		t.Fatal(err)
	}
	<-wakes
	q.sendMx.Lock()
	q.replyNext = time.Now().Add(time.Second)
	q.sendMx.Unlock()
	if q.Peek() != nil {
		t.Fatal("spacing bypassed before close")
	}
	q.CloseWithError(errors.New("closed"))
	if q.Peek() != nil {
		t.Fatal("closed queue released a frame")
	}
	q.sendMx.Lock()
	defer q.sendMx.Unlock()
	if q.replyWake != nil {
		t.Fatal("close retained timer")
	}
}

func TestBlackwireReplyPacerBoundedAddCancellation(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger)
	for i := 0; i < maxDatagramSendQueueLen; i++ {
		if err := q.Add(&wire.DatagramFrame{Data: []byte{0}}); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() { done <- q.Add(&wire.DatagramFrame{Data: []byte{1}}) }()
	select {
	case <-done:
		t.Fatal("queue exceeded existing bound")
	case <-time.After(20 * time.Millisecond):
	}
	expected := errors.New("closed")
	q.CloseWithError(expected)
	select {
	case err := <-done:
		if err != expected {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked writer survived close")
	}
}

func TestBlackwireReplyPacerLateWakeDoesNotBurst(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger)
	for i := 0; i < 3; i++ {
		if err := q.Add(&wire.DatagramFrame{Data: []byte{0}}); err != nil {
			t.Fatal(err)
		}
	}
	q.replyNext = time.Now().Add(-time.Second)
	if q.Peek() == nil {
		t.Fatal("late frame blocked")
	}
	q.Pop()
	q.sendMx.Lock()
	next := q.replyNext
	q.sendMx.Unlock()
	if !next.After(time.Now()) {
		t.Fatal("late send preserved expired spacing")
	}
	q.CloseWithError(errors.New("closed"))
}
