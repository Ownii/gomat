package gomat

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var fastPeer = MRPParams{IdleInterval: 20 * time.Millisecond, ActiveInterval: 20 * time.Millisecond, ActiveThreshold: time.Second}

// fakePeer is the device side of an unencrypted session.
type fakePeer struct {
	t       *testing.T
	conn    *net.UDPConn
	counter uint32
	session uint16 // session ID the peer puts on its messages
	last    []byte // last datagram the peer sent
}

type datagram struct {
	raw   []byte
	msg   MessageHeader
	proto ProtocolMessageHeader
	from  net.Addr
}

func newFakePeer(t *testing.T) (*fakePeer, *SecureChannel) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	sc, err := StartSecureChannel(net.ParseIP("127.0.0.1"), conn.LocalAddr().(*net.UDPAddr).Port, 0)
	if err != nil {
		t.Fatal(err)
	}
	sc.Peer = fastPeer
	sc.ReadTimeout = 2 * time.Second
	t.Cleanup(func() { sc.Udp.Udp.Close() })
	return &fakePeer{t: t, conn: conn, counter: 1000}, &sc
}

// collect returns every datagram that arrives within wait.
func (p *fakePeer) collect(wait time.Duration) []datagram {
	var out []datagram
	deadline := time.Now().Add(wait)
	for {
		d, ok := p.read(deadline)
		if !ok {
			return out
		}
		out = append(out, d)
	}
}

func (p *fakePeer) read(deadline time.Time) (datagram, bool) {
	buf := make([]byte, 4096)
	p.conn.SetReadDeadline(deadline)
	n, from, err := p.conn.ReadFrom(buf)
	if err != nil {
		return datagram{}, false
	}
	d := datagram{raw: buf[:n], from: from}
	b := bytes.NewBuffer(d.raw)
	d.msg.Decode(b)
	d.proto.Decode(b)
	return d, true
}

func (p *fakePeer) next() datagram {
	p.t.Helper()
	d, ok := p.read(time.Now().Add(time.Second))
	if !ok {
		p.t.Fatal("peer received nothing")
	}
	return d
}

// send transmits a message from the peer; flags and ack counter go into the protocol header.
func (p *fakePeer) send(to net.Addr, flags byte, opcode Opcode, exchange uint16, ackCounter uint32, payload []byte) uint32 {
	p.counter++
	var b bytes.Buffer
	msg := MessageHeader{sessionId: p.session, MessageCounter: p.counter}
	msg.Encode(&b)
	proto := ProtocolMessageHeader{ExchangeFlags: flags, Opcode: opcode, ExchangeId: exchange, ProtocolId: ProtocolIdInteraction}
	proto.Encode(&b)
	if flags&exchangeFlagsAcknowledge != 0 {
		b.Write([]byte{byte(ackCounter), byte(ackCounter >> 8), byte(ackCounter >> 16), byte(ackCounter >> 24)})
	}
	b.Write(payload)
	p.last = b.Bytes()
	p.resend(to)
	return p.counter
}

func (p *fakePeer) resend(to net.Addr) {
	if _, err := p.conn.WriteTo(p.last, to); err != nil {
		p.t.Fatal(err)
	}
}

func (p *fakePeer) standaloneAck(to net.Addr, exchange uint16, counter uint32) {
	p.counter++
	var b bytes.Buffer
	msg := MessageHeader{MessageCounter: p.counter}
	msg.Encode(&b)
	b.Write(ackGen(ProtocolMessageHeader{ExchangeFlags: exchangeFlagsInitiator, ExchangeId: exchange}, counter))
	if _, err := p.conn.WriteTo(b.Bytes(), to); err != nil {
		p.t.Fatal(err)
	}
}

const flagReliable = 0x4

func (m *mrpSession) pendingCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.pending)
}

func reliableRequest(exchange uint16) []byte {
	var b bytes.Buffer
	proto := ProtocolMessageHeader{ExchangeFlags: exchangeFlagsInitiator | flagReliable, Opcode: INTERACTION_OPCODE_READ_REQ, ExchangeId: exchange, ProtocolId: ProtocolIdInteraction}
	proto.Encode(&b)
	b.Write([]byte{0x15, 0x18})
	return b.Bytes()
}

func TestReliableMessageIsRetransmittedWithSameBytes(t *testing.T) {
	peer, sc := newFakePeer(t)
	if err := sc.Send(reliableRequest(7)); err != nil {
		t.Fatal(err)
	}
	got := peer.collect(150 * time.Millisecond)
	if len(got) < 2 {
		t.Fatalf("got %d datagrams, want a retransmission", len(got))
	}
	if !bytes.Equal(got[0].raw, got[1].raw) {
		t.Fatal("retransmission differs from the original")
	}
}

func TestAckStopsRetransmission(t *testing.T) {
	peer, sc := newFakePeer(t)
	go sc.Receive()
	sc.Send(reliableRequest(7))
	first := peer.next()
	peer.standaloneAck(first.from, 7, first.msg.MessageCounter)
	if got := peer.collect(200 * time.Millisecond); len(got) != 0 {
		t.Fatalf("%d datagrams after the ack", len(got))
	}
}

func TestGivesUpAfterFiveTransmissions(t *testing.T) {
	peer, sc := newFakePeer(t)
	var attempts []int
	var gaveUp atomic.Int32
	var mu sync.Mutex
	sc.OnRetransmit = func(exchange uint16, attempt int) {
		mu.Lock()
		attempts = append(attempts, attempt)
		mu.Unlock()
	}
	sc.OnGiveUp = func(exchange uint16, err error) {
		if exchange != 7 || !errors.Is(err, ErrNoAck) {
			t.Errorf("OnGiveUp(%d, %v)", exchange, err)
		}
		gaveUp.Add(1)
	}
	sc.Send(reliableRequest(7))
	if got := peer.collect(time.Second); len(got) != 5 {
		t.Fatalf("got %d datagrams, want 5", len(got))
	}
	if gaveUp.Load() != 1 {
		t.Fatalf("OnGiveUp called %d times", gaveUp.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if fmt.Sprint(attempts) != "[1 2 3 4]" {
		t.Fatalf("OnRetransmit attempts %v", attempts)
	}
}

func TestUnreliableMessageIsNotRetransmitted(t *testing.T) {
	peer, sc := newFakePeer(t)
	msg := reliableRequest(7)
	msg[0] &^= flagReliable
	sc.Send(msg)
	if got := peer.collect(200 * time.Millisecond); len(got) != 1 {
		t.Fatalf("got %d datagrams, want 1", len(got))
	}
}

func TestCancelExchangeStopsRetransmission(t *testing.T) {
	peer, sc := newFakePeer(t)
	sc.Send(reliableRequest(7))
	peer.next()
	sc.CancelExchange(7)
	if got := peer.collect(200 * time.Millisecond); len(got) != 0 {
		t.Fatalf("%d datagrams after cancel", len(got))
	}
}

func TestCloseStopsRetransmissionsWithoutCallback(t *testing.T) {
	peer, sc := newFakePeer(t)
	var gaveUp atomic.Int32
	sc.OnGiveUp = func(uint16, error) { gaveUp.Add(1) }
	sc.Send(reliableRequest(7))
	peer.next()
	sc.Close()
	got := peer.collect(300 * time.Millisecond)
	if len(got) != 1 || got[0].proto.Opcode != SEC_CHAN_OPCODE_STATUS_REP {
		t.Fatalf("after Close want only CloseSession, got %d datagrams", len(got))
	}
	if gaveUp.Load() != 0 {
		t.Fatal("OnGiveUp called after Close")
	}
}

func TestCloseSessionIsSentOnce(t *testing.T) {
	peer, sc := newFakePeer(t)
	sc.closeSession()
	if got := peer.collect(300 * time.Millisecond); len(got) != 1 {
		t.Fatalf("got %d CloseSession datagrams, want 1", len(got))
	}
}

func TestConcurrentSendsWhileAcking(t *testing.T) {
	peer, sc := newFakePeer(t)
	sc.Peer = MRPParams{IdleInterval: 200 * time.Millisecond, ActiveInterval: 200 * time.Millisecond}
	go func() {
		for {
			if _, err := sc.Receive(); err != nil {
				return
			}
		}
	}()
	const sends = 20
	var wg sync.WaitGroup
	for i := 0; i < sends; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			sc.Send(reliableRequest(uint16(100 + i)))
		}()
	}
	acked := map[uint16]bool{}
	for len(acked) < sends {
		d := peer.next()
		peer.standaloneAck(d.from, d.proto.ExchangeId, d.msg.MessageCounter)
		acked[d.proto.ExchangeId] = true
	}
	wg.Wait()
	deadline := time.Now().Add(time.Second)
	for sc.mrp.pendingCount() > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := sc.mrp.pendingCount(); n != 0 {
		t.Fatalf("%d messages still pending after all acks", n)
	}
}

func TestPaseHandshakeIsRetransmitted(t *testing.T) {
	peer, sc := newFakePeer(t)
	go Spake2pExchange(20202021, sc.Udp)
	got := peer.collect(1200 * time.Millisecond)
	if len(got) < 2 || !bytes.Equal(got[0].raw, got[1].raw) {
		t.Fatalf("PBKDFParamRequest sent %d times, want a retransmission", len(got))
	}
}
