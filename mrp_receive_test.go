package gomat

import (
	"bytes"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

var emptyStruct = []byte{0x15, 0x18}

func channelAddr(sc *SecureChannel) net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: sc.Udp.Udp.LocalAddr().(*net.UDPAddr).Port}
}

func TestOnlyReliableMessagesAreAcked(t *testing.T) {
	peer, sc := newFakePeer(t)
	counter := peer.send(channelAddr(sc), flagReliable, INTERACTION_OPCODE_REPORT_DATA, 9, 0, emptyStruct)
	if _, err := sc.Receive(); err != nil {
		t.Fatal(err)
	}
	ack := peer.next()
	if ack.proto.Opcode != SEC_CHAN_OPCODE_ACK || ack.proto.ackCounter != counter {
		t.Fatalf("got opcode 0x%x ack %d, want standalone ack for %d", ack.proto.Opcode, ack.proto.ackCounter, counter)
	}

	peer.send(channelAddr(sc), 0, INTERACTION_OPCODE_REPORT_DATA, 9, 0, emptyStruct)
	if _, err := sc.Receive(); err != nil {
		t.Fatal(err)
	}
	if got := peer.collect(100 * time.Millisecond); len(got) != 0 {
		t.Fatalf("unreliable message was acked (%d datagrams)", len(got))
	}
}

func TestDuplicateIsAckedButNotDelivered(t *testing.T) {
	peer, sc := newFakePeer(t)
	var duplicates atomic.Int32
	sc.OnDuplicate = func(uint16, uint32) { duplicates.Add(1) }
	sc.ReadTimeout = 200 * time.Millisecond
	peer.send(channelAddr(sc), flagReliable, INTERACTION_OPCODE_REPORT_DATA, 9, 0, emptyStruct)
	peer.resend(channelAddr(sc))

	if _, err := sc.Receive(); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.Receive(); err == nil {
		t.Fatal("duplicate delivered")
	}
	if got := peer.collect(100 * time.Millisecond); len(got) != 2 {
		t.Fatalf("got %d acks, want one per copy", len(got))
	}
	if duplicates.Load() != 1 {
		t.Fatalf("OnDuplicate called %d times", duplicates.Load())
	}
}

func TestPiggybackAckStopsRetransmission(t *testing.T) {
	peer, sc := newFakePeer(t)
	sc.Send(reliableRequest(7))
	req := peer.next()
	peer.send(req.from, exchangeFlagsAcknowledge, INTERACTION_OPCODE_REPORT_DATA, 7, req.msg.MessageCounter, emptyStruct)
	got, err := sc.Receive()
	if err != nil || got.ProtocolHeader.Opcode != INTERACTION_OPCODE_REPORT_DATA {
		t.Fatalf("Receive = %v, %v", got.ProtocolHeader.Opcode, err)
	}
	for _, d := range peer.collect(200 * time.Millisecond) {
		if bytes.Equal(d.raw, req.raw) {
			t.Fatal("retransmitted after the piggybacked ack")
		}
	}
}

func TestForeignSessionIsDropped(t *testing.T) {
	peer, sc := newFakePeer(t)
	peer.session = 1
	peer.send(channelAddr(sc), 0, INTERACTION_OPCODE_STATUS_RSP, 9, 0, emptyStruct)
	peer.session = 0
	peer.send(channelAddr(sc), 0, INTERACTION_OPCODE_REPORT_DATA, 9, 0, emptyStruct)
	got, err := sc.Receive()
	if err != nil || got.ProtocolHeader.Opcode != INTERACTION_OPCODE_REPORT_DATA {
		t.Fatalf("Receive = 0x%x, %v; want the message of the own session", got.ProtocolHeader.Opcode, err)
	}
}

func TestUndecryptableIsDropped(t *testing.T) {
	peer, sc := newFakePeer(t)
	key := bytes.Repeat([]byte{7}, 16)
	sc.decrypt_key, sc.encrypt_key = key, key
	sc.remote_node, sc.local_node = make([]byte, 8), make([]byte, 8)
	sc.localSession = 5
	device := SecureChannel{encrypt_key: key, local_node: make([]byte, 8), session: 5}

	var garbage bytes.Buffer
	(&MessageHeader{sessionId: 5, MessageCounter: 1}).Encode(&garbage)
	garbage.Write(bytes.Repeat([]byte{0xAB}, 24))
	peer.conn.WriteTo(garbage.Bytes(), channelAddr(sc))

	var plain bytes.Buffer
	(&ProtocolMessageHeader{Opcode: INTERACTION_OPCODE_REPORT_DATA, ExchangeId: 9, ProtocolId: ProtocolIdInteraction}).Encode(&plain)
	plain.Write(emptyStruct)
	_, valid, err := device.seal(plain.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	peer.conn.WriteTo(valid, channelAddr(sc))

	got, err := sc.Receive()
	if err != nil || got.ProtocolHeader.Opcode != INTERACTION_OPCODE_REPORT_DATA {
		t.Fatalf("Receive = 0x%x, %v; want the valid message", got.ProtocolHeader.Opcode, err)
	}
}

func TestGiveUpWakesBlockedReceive(t *testing.T) {
	_, sc := newFakePeer(t)
	sc.ReadTimeout = 30 * time.Second
	sc.Send(reliableRequest(7))
	start := time.Now()
	_, err := sc.Receive()
	if !errors.Is(err, ErrNoAck) {
		t.Fatalf("Receive error %v, want ErrNoAck", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

func TestGiveUpWithCallbackDoesNotFailReceive(t *testing.T) {
	_, sc := newFakePeer(t)
	sc.OnGiveUp = func(uint16, error) {}
	sc.ReadTimeout = 600 * time.Millisecond
	sc.Send(reliableRequest(7))
	start := time.Now()
	_, err := sc.Receive()
	if err == nil || errors.Is(err, ErrNoAck) {
		t.Fatalf("Receive error %v, want the read timeout", err)
	}
	if time.Since(start) < 500*time.Millisecond {
		t.Fatalf("Receive ended after %v, before its own timeout", time.Since(start))
	}
}
