package gomat

import (
	"errors"
	"fmt"
	"math"
	"math/rand"
	"sync"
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

// The session IDs gomat asks the peer to use for its messages to us.
const (
	paseLocalSession = 1
	caseLocalSession = 222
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

// mrpSession is the MRP state of one session (Core 4.12.6). It sits behind a
// pointer because SecureChannel values are copied around; every copy of one
// session must share it, and a new session must not inherit it.
type mrpSession struct {
	mu      sync.Mutex
	pending map[uint16]*pendingMsg // one per exchange (4.12.3)
	window  rxWindow
	lastRx  time.Time
	closed  bool
	gaveUp  chan uint16
}

type pendingMsg struct {
	counter uint32
	packet  []byte
	sends   int
	timer   *time.Timer
}

func newMRPSession() *mrpSession {
	return &mrpSession{pending: map[uint16]*pendingMsg{}, gaveUp: make(chan uint16, 1)}
}

// track registers a reliable message before it is sent, so an ack that beats
// the registration cannot be missed.
func (sc *SecureChannel) track(exchange uint16, counter uint32, packet []byte) {
	m := sc.mrp
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.drop(exchange)
	p := &pendingMsg{counter: counter, packet: packet, sends: 1}
	p.timer = time.AfterFunc(sc.nextBackoff(0), func() { sc.retransmit(exchange, p) })
	m.pending[exchange] = p
}

// nextBackoff needs m.mu held.
func (sc *SecureChannel) nextBackoff(sendCount int) time.Duration {
	active := time.Since(sc.mrp.lastRx) < sc.Peer.withDefaults().ActiveThreshold
	return backoff(sc.Peer, active, sendCount, rand.Float64())
}

func (sc *SecureChannel) retransmit(exchange uint16, p *pendingMsg) {
	m := sc.mrp
	m.mu.Lock()
	if m.closed || m.pending[exchange] != p {
		m.mu.Unlock()
		return
	}
	if p.sends >= mrpMaxTransmissions {
		delete(m.pending, exchange)
		m.mu.Unlock()
		sc.giveUp(exchange)
		return
	}
	attempt := p.sends
	p.sends++
	p.timer = time.AfterFunc(sc.nextBackoff(attempt), func() { sc.retransmit(exchange, p) })
	m.mu.Unlock()

	if err := sc.Udp.send(p.packet); err != nil {
		sc.forget(exchange, p)
		return
	}
	if sc.OnRetransmit != nil {
		sc.OnRetransmit(exchange, attempt)
	}
}

func (sc *SecureChannel) giveUp(exchange uint16) {
	if sc.OnGiveUp != nil {
		sc.OnGiveUp(exchange, ErrNoAck)
		return
	}
	select {
	case sc.mrp.gaveUp <- exchange:
	default:
	}
	// Wakes a Receive blocked on the socket; it reports ErrNoAck.
	sc.Udp.Udp.SetReadDeadline(time.Now())
}

func (sc *SecureChannel) forget(exchange uint16, p *pendingMsg) {
	m := sc.mrp
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending[exchange] == p {
		m.drop(exchange)
	}
}

// drop needs m.mu held.
func (m *mrpSession) drop(exchange uint16) {
	if p := m.pending[exchange]; p != nil {
		p.timer.Stop()
		delete(m.pending, exchange)
	}
}

// received notes peer activity, removes the pending message an ack refers to
// and reports whether the message is a duplicate.
func (m *mrpSession) received(proto ProtocolMessageHeader, counter uint32, encrypted bool) (duplicate bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastRx = time.Now()
	if proto.ExchangeFlags&exchangeFlagsAcknowledge != 0 {
		for exchange, p := range m.pending {
			if p.counter == proto.ackCounter {
				m.drop(exchange)
				break
			}
		}
	}
	return m.window.accept(counter, encrypted)
}

// takeGiveUp returns ErrNoAck once for a give-up nobody was told about.
func (sc *SecureChannel) takeGiveUp() error {
	if sc.mrp == nil {
		return nil
	}
	select {
	case exchange := <-sc.mrp.gaveUp:
		return fmt.Errorf("exchange %d: %w", exchange, ErrNoAck)
	default:
		return nil
	}
}

// CancelExchange stops retransmitting the pending message of an exchange the
// caller has given up on.
func (sc *SecureChannel) CancelExchange(exchange uint16) {
	if m := sc.mrp; m != nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.drop(exchange)
	}
}

func (m *mrpSession) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	for exchange := range m.pending {
		m.drop(exchange)
	}
}

// newSecureMRPSession starts an encrypted session: the peer's counter is new
// for us, so every counter above 0 is fresh (4.6.5.4) and a reordered first
// pair is not mistaken for a duplicate.
func newSecureMRPSession() *mrpSession {
	m := newMRPSession()
	m.window = rxWindow{seen: math.MaxUint32, initialized: true}
	return m
}
