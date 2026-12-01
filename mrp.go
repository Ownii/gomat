package gomat

import (
	"errors"
	"math"
	"time"
)

// MRPParams are the session timings the peer advertises (SII, SAI, SAT); zero
// values fall back to the Core spec defaults (4.13.1).
type MRPParams struct {
	IdleInterval    time.Duration
	ActiveInterval  time.Duration
	ActiveThreshold time.Duration
}

// ErrNoAck reports that a reliable message stayed unacknowledged after
// mrpMaxTransmissions sends.
var ErrNoAck = errors.New("no acknowledgement from peer")

const (
	mrpMaxTransmissions = 5
	mrpBackoffBase      = 1.6
	mrpBackoffJitter    = 0.25
	mrpBackoffMargin    = 1.1
	mrpBackoffThreshold = 1
	msgCounterWindow    = 32
)

func (p MRPParams) withDefaults() MRPParams {
	if p.IdleInterval == 0 {
		p.IdleInterval = 500 * time.Millisecond
	}
	if p.ActiveInterval == 0 {
		p.ActiveInterval = 300 * time.Millisecond
	}
	if p.ActiveThreshold == 0 {
		p.ActiveThreshold = 4 * time.Second
	}
	return p
}

// backoff is mrpBackoffTime from Core 4.12.2.1; sendCount counts the sends
// before this one, jitter is the random factor in [0,1).
func backoff(p MRPParams, peerActive bool, sendCount int, jitter float64) time.Duration {
	p = p.withDefaults()
	base := p.IdleInterval
	if peerActive {
		base = p.ActiveInterval
	}
	exp := max(0, sendCount-mrpBackoffThreshold)
	factor := mrpBackoffMargin * math.Pow(mrpBackoffBase, float64(exp)) * (1 + jitter*mrpBackoffJitter)
	return time.Duration(float64(base) * factor)
}

// rxWindow is the message reception state of one session (Core 4.6.5): the
// highest counter seen and a bitmap of the 32 counters below it.
type rxWindow struct {
	max         uint32
	seen        uint32 // bit i: max-1-i was received
	initialized bool
}

// accept records counter and reports whether it is a duplicate. Encrypted
// sessions follow 4.6.5.2 ("with maximum"), unencrypted ones the more
// permissive 4.6.5.3, where a counter behind the window restarts it.
func (w *rxWindow) accept(counter uint32, encrypted bool) (duplicate bool) {
	if !w.initialized {
		*w = rxWindow{max: counter, seen: math.MaxUint32, initialized: true}
		return false
	}
	ahead := counter - w.max
	if encrypted {
		if counter > w.max {
			w.advance(ahead)
			return false
		}
	} else if ahead != 0 && ahead < 1<<31 {
		w.advance(ahead)
		return false
	}
	if counter == w.max {
		return true
	}
	behind := w.max - counter
	if behind > msgCounterWindow {
		if encrypted {
			return true
		}
		*w = rxWindow{max: counter, initialized: true}
		return false
	}
	bit := uint32(1) << (behind - 1)
	if w.seen&bit != 0 {
		return true
	}
	w.seen |= bit
	return false
}

// Shifts of 32 or more yield 0 in Go, which forgets the whole window as intended.
func (w *rxWindow) advance(by uint32) {
	w.seen = w.seen<<by | 1<<(by-1)
	w.max += by
}
