// Diagnostic tests copied into private quic-go/internal/ackhandler only.
package ackhandler

import (
	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"testing"
	"time"
)

func TestBlackwireSchedulerPreservesPriorityAndDeadline(t *testing.T) {
	now := monotime.Time(time.Second)
	p := blackwireSchedulerPacer{next: now.Add(5 * time.Millisecond)}
	expectedMode := SendAny
	if blackwireSchedulerSpacing > 0 {
		expectedMode = SendPacingLimited
	}
	if p.mode(SendAny, now) != expectedMode {
		t.Fatal("ordinary send bypassed scheduler")
	}
	for _, mode := range []SendMode{SendNone, SendAck, SendPacingLimited, SendPTOInitial, SendPTOHandshake, SendPTOAppData} {
		if p.mode(mode, now) != mode {
			t.Fatal("changed controller/PTO priority")
		}
	}
	base := now.Add(time.Millisecond)
	expectedDeadline := base
	if blackwireSchedulerSpacing > 0 {
		expectedDeadline = p.next
	}
	if p.deadline(base, now) != expectedDeadline {
		t.Fatal("lost scheduler deadline")
	}
	later := now.Add(10 * time.Millisecond)
	if p.deadline(later, now) != later {
		t.Fatal("shortened congestion deadline")
	}
	if p.mode(SendAny, later) != SendAny || p.deadline(0, later) != 0 {
		t.Fatal("expired scheduler caused a busy timer")
	}
}

func TestBlackwireSchedulerLateWakeResetsSpacing(t *testing.T) {
	now := monotime.Time(time.Second)
	p := blackwireSchedulerPacer{}
	p.sent(now)
	late := now.Add(time.Second)
	p.sent(late)
	if p.next != late.Add(blackwireSchedulerSpacing) {
		t.Fatal("late wake retained expired deadline")
	}
	if blackwireSchedulerSpacing > 0 && p.mode(SendAny, late) != SendPacingLimited {
		t.Fatal("late wake allowed a catch-up burst")
	}
}

func TestBlackwireSchedulerEligibility(t *testing.T) {
	if !blackwireSchedulerEligible(protocol.Encryption1RTT, true, false, false, false) {
		t.Fatal("application packet unpaced")
	}
	if !blackwireSchedulerEligible(protocol.Encryption0RTT, true, false, false, false) {
		t.Fatal("early application packet unpaced")
	}
	for _, flags := range [][4]bool{{false, false, false, false}, {true, true, false, false}, {true, false, true, false}, {true, false, false, true}} {
		if blackwireSchedulerEligible(protocol.Encryption1RTT, flags[0], flags[1], flags[2], flags[3]) {
			t.Fatal("ACK/probe entered ordinary pacing")
		}
	}
	for _, level := range []protocol.EncryptionLevel{protocol.EncryptionInitial, protocol.EncryptionHandshake} {
		if blackwireSchedulerEligible(level, true, false, false, false) {
			t.Fatal("handshake entered application pacing")
		}
	}
}
