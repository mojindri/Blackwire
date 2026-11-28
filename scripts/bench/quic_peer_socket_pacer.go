// Diagnostic template copied only into a private quic-go source tree.
package quic

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

type blackwireSocketPacer struct {
	mu      sync.Mutex
	spacing time.Duration
	last    time.Time
}

func (p *blackwireSocketPacer) write(data []byte, gsoSize uint16, send func() error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if gsoSize != 0 {
		return errors.New("diagnostic socket pacer requires GSO disabled")
	}
	if delay := time.Until(p.last.Add(p.spacing)); !p.last.IsZero() && delay > 0 {
		timer := time.NewTimer(delay)
		<-timer.C
	}
	start := time.Now().UnixNano()
	err := send()
	if err == nil {
		p.last = time.Now()
	}
	p.trace("normal", data, start, err)
	return err
}

func (p *blackwireSocketPacer) trace(kind string, data []byte, start int64, err error) {
	event, _ := json.Marshal(map[string]any{"kind": kind, "conn": fmt.Sprintf("%p", p),
		"hash": fmt.Sprintf("%x", sha256.Sum256(data)), "bytes": len(data),
		"attempt_ns": start, "time_ns": time.Now().UnixNano(), "success": err == nil})
	fmt.Fprintf(os.Stderr, "BW_SEND %s\n", event)
}
