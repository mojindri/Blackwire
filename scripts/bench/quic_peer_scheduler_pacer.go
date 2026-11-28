// Diagnostic template copied into private quic-go/internal/ackhandler only.
package ackhandler

import (
	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"time"
)

const blackwireSchedulerSpacing = __SPACING_MS__ * time.Millisecond

type blackwireSchedulerPacer struct{ next monotime.Time }

func (p *blackwireSchedulerPacer) mode(mode SendMode, now monotime.Time) SendMode {
	if blackwireSchedulerSpacing > 0 && mode == SendAny && p.next.After(now) {
		return SendPacingLimited
	}
	return mode
}
func (p *blackwireSchedulerPacer) deadline(base, now monotime.Time) monotime.Time {
	if blackwireSchedulerSpacing > 0 && p.next.After(now) && p.next.After(base) {
		return p.next
	}
	return base
}
func (p *blackwireSchedulerPacer) sent(now monotime.Time) {
	p.next = now.Add(blackwireSchedulerSpacing)
}

func blackwireSchedulerEligible(level protocol.EncryptionLevel, eliciting, mtu, path, pto bool) bool {
	return (level == protocol.Encryption0RTT || level == protocol.Encryption1RTT) && eliciting && !mtu && !path && !pto
}
