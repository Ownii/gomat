package gomat

import (
	"bytes"
	"crypto/aes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/tom-code/gomat/ccm"
	"github.com/tom-code/gomat/mattertlv"
)

type udpChannel struct {
	Udp            net.PacketConn
	Remote_address net.UDPAddr
}

func startUdpChannel(remote_ip net.IP, remote_port, local_port int) (*udpChannel, error) {
	var out *udpChannel = new(udpChannel)
	out.Remote_address = net.UDPAddr{
		IP:   remote_ip,
		Port: remote_port,
	}
	var err error
	out.Udp, err = net.ListenPacket("udp", fmt.Sprintf(":%d", local_port))
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (ch *udpChannel) send(data []byte) error {
	_, err := ch.Udp.WriteTo(data, &ch.Remote_address)
	return err
}

// RecvBufSize is the size of the UDP receive buffer in bytes.
const RecvBufSize = 64 * 1024

func (ch *udpChannel) receive() ([]byte, error) {
	buf := make([]byte, RecvBufSize)
	n, _, errx := ch.Udp.ReadFrom(buf)
	if errx != nil {
		return []byte{}, errx
	}
	return buf[:n], nil
}

func make_nonce3(counter uint32, node []byte) []byte {
	var n bytes.Buffer
	n.WriteByte(0)
	binary.Write(&n, binary.LittleEndian, counter)
	n.Write(node)
	return n.Bytes()
}

// DefaultReadTimeout is the default timeout for reading from a Matter device.
const DefaultReadTimeout = 3 * time.Second

type SecureChannel struct {
	Udp         *udpChannel
	encrypt_key []byte
	decrypt_key []byte
	remote_node []byte
	local_node  []byte
	Counter     uint32
	session     int
	ReadTimeout time.Duration
	// AttestationChallenge is the session's out-of-band attestation challenge (Core 4.14.1); set
	// for PASE sessions only.
	AttestationChallenge []byte

	// Peer holds the timings the peer advertises (SII/SAI/SAT); zero fields mean
	// the spec defaults.
	Peer MRPParams
	// OnRetransmit, OnGiveUp and OnDuplicate are optional hooks for logging
	// and for failing a waiting exchange. Without OnGiveUp, a give-up makes
	// Receive return ErrNoAck instead.
	OnRetransmit func(exchangeID uint16, attempt int)
	OnGiveUp     func(exchangeID uint16, err error)
	OnDuplicate  func(exchangeID uint16, counter uint32)

	mrp          *mrpSession
	localSession uint16
}

// StartSecureChannel initializes secure channel for plain unencrypted communication.
// It initializes UDP interface and blocks local udp port.
// Secure channel becomes encrypted after encryption keys are supplied.
func StartSecureChannel(remote_ip net.IP, remote_port, local_port int) (SecureChannel, error) {
	udp, err := startUdpChannel(remote_ip, remote_port, local_port)
	if err != nil {
		return SecureChannel{}, err
	}
	return SecureChannel{
		Udp:     udp,
		Counter: randomUint32(),
		mrp:     newMRPSession(),
	}, nil
}

// Receive returns the next message of this session. Standalone acks,
// duplicates, packets of other sessions and packets that fail authentication
// are consumed here and never returned (Core 4.6.5, 4.12.5.2).
func (sc *SecureChannel) Receive() (DecodedGeneric, error) {
	var deadline time.Time
	if sc.ReadTimeout > 0 {
		deadline = time.Now().Add(sc.ReadTimeout)
	}
	// Also clears a deadline a give-up set to wake an earlier Receive.
	sc.Udp.Udp.SetReadDeadline(deadline)
	for {
		if err := sc.takeGiveUp(); err != nil {
			return DecodedGeneric{}, err
		}
		data, err := sc.Udp.receive()
		if err != nil {
			if gaveUp := sc.takeGiveUp(); gaveUp != nil {
				return DecodedGeneric{}, gaveUp
			}
			// A give-up of another session on the same socket woke us early.
			if errors.Is(err, os.ErrDeadlineExceeded) && (deadline.IsZero() || time.Now().Before(deadline)) {
				sc.Udp.Udp.SetReadDeadline(deadline)
				continue
			}
			return DecodedGeneric{}, err
		}
		out, ok := sc.open(data)
		if !ok || !sc.processReliability(out) {
			continue
		}
		if out.ProtocolHeader.ProtocolId == ProtocolIdSecureChannel && out.ProtocolHeader.Opcode == SEC_CHAN_OPCODE_STATUS_REP {
			buf := bytes.NewBuffer(out.Payload)
			binary.Read(buf, binary.LittleEndian, &out.StatusReport.GeneralCode)
			binary.Read(buf, binary.LittleEndian, &out.StatusReport.ProtocolId)
			binary.Read(buf, binary.LittleEndian, &out.StatusReport.ProtocolCode)
			return out, nil
		}
		if len(out.Payload) > 0 {
			tlv, err := mattertlv.Decode(out.Payload)
			if err != nil {
				return DecodedGeneric{}, fmt.Errorf("TLV decode: %w", err)
			}
			out.Tlv = tlv
		}
		return out, nil
	}
}

// open decodes and decrypts one datagram; false means drop it.
func (sc *SecureChannel) open(data []byte) (DecodedGeneric, bool) {
	decode_buffer := bytes.NewBuffer(data)
	var out DecodedGeneric
	if err := out.MessageHeader.Decode(decode_buffer); err != nil {
		return out, false
	}
	// Commissioning runs PASE and CASE on one socket; a late retransmission
	// of the other session must not be read as ours.
	if sc.mrp != nil && out.MessageHeader.sessionId != sc.localSession {
		return out, false
	}
	add := data[:len(data)-decode_buffer.Len()]
	body := decode_buffer

	if len(sc.decrypt_key) > 0 {
		nonce := make_nonce3(out.MessageHeader.MessageCounter, sc.remote_node)
		c, err := aes.NewCipher(sc.decrypt_key)
		if err != nil {
			return out, false
		}
		ccm, err := ccm.NewCCM(c, 16, len(nonce))
		if err != nil {
			return out, false
		}
		plain, err := ccm.Open(nil, nonce, decode_buffer.Bytes(), add)
		if err != nil {
			return out, false
		}
		body = bytes.NewBuffer(plain)
	}
	out.ProtocolHeader.Decode(body)
	if body.Len() > 0 {
		out.Payload = append([]byte(nil), body.Bytes()...)
	}
	return out, true
}

// processReliability handles acks and duplicates; false means the message is
// consumed by this layer.
func (sc *SecureChannel) processReliability(out DecodedGeneric) bool {
	proto := out.ProtocolHeader
	counter := out.MessageHeader.MessageCounter
	duplicate := sc.mrp != nil && sc.mrp.received(proto, counter, len(sc.decrypt_key) > 0)
	if proto.ExchangeFlags&exchangeFlagsReliable != 0 {
		sc.sendOnce(ackGen(proto, counter))
	}
	if proto.ProtocolId == ProtocolIdSecureChannel && proto.Opcode == SEC_CHAN_OPCODE_ACK {
		return false
	}
	if duplicate {
		if sc.OnDuplicate != nil {
			sc.OnDuplicate(proto.ExchangeId, counter)
		}
		return false
	}
	return true
}

// Send sends Protocol Message via secure channel. It creates Matter Message by adding Message Header.
// Protocol Message is aes-ccm encrypted when channel does have encryption keys.
// When encryption keys are empty plain Message is sent.
// A message with the R flag is retransmitted until the peer acknowledges it (Core 4.12).
func (sc *SecureChannel) Send(data []byte) error {
	counter, packet, err := sc.seal(data)
	if err != nil {
		return err
	}
	var proto ProtocolMessageHeader
	proto.Decode(bytes.NewBuffer(data))
	if sc.mrp == nil || proto.ExchangeFlags&exchangeFlagsReliable == 0 {
		return sc.Udp.send(packet)
	}
	sc.track(proto.ExchangeId, counter, packet)
	if err := sc.Udp.send(packet); err != nil {
		sc.CancelExchange(proto.ExchangeId)
		return err
	}
	return nil
}

func (sc *SecureChannel) sendOnce(data []byte) error {
	_, packet, err := sc.seal(data)
	if err != nil {
		return err
	}
	return sc.Udp.send(packet)
}

// seal adds the message header and encrypts; the bytes are final, so a
// retransmission reuses them unchanged (4.12.5.1).
func (sc *SecureChannel) seal(data []byte) (uint32, []byte, error) {
	// Atomic: concurrent senders (and the ack in Receive) must never share a
	// counter, it is also the AES-CCM nonce.
	counter := atomic.AddUint32(&sc.Counter, 1)
	var buffer bytes.Buffer
	msg := MessageHeader{
		sessionId:      uint16(sc.session),
		securityFlags:  0,
		MessageCounter: counter,
		sourceNodeId:   []byte{1, 2, 3, 4, 5, 6, 7, 8},
	}
	msg.Encode(&buffer)
	if len(sc.encrypt_key) == 0 {
		buffer.Write(data)
		return counter, buffer.Bytes(), nil
	}
	header_slice := buffer.Bytes()
	add2 := make([]byte, len(header_slice))
	copy(add2, header_slice)

	nonce := make_nonce3(counter, sc.local_node)

	c, err := aes.NewCipher(sc.encrypt_key)
	if err != nil {
		return 0, nil, err
	}
	ccm, err := ccm.NewCCM(c, 16, len(nonce))
	if err != nil {
		return 0, nil, err
	}
	buffer.Write(ccm.Seal(nil, nonce, data, add2))
	return counter, buffer.Bytes(), nil
}

// Close secure channel. Send close session message to remote end and relase UDP port.
func (sc *SecureChannel) Close() {
	if sc.Udp == nil || sc.Udp.Udp == nil {
		return
	}
	if sc.mrp != nil {
		sc.mrp.close()
	}
	sc.closeSession()
	sc.Udp.Udp.Close()
}

func (sc *SecureChannel) closeSession() {
	sr := EncodeStatusReport(StatusReportElements{
		GeneralCode:  0,
		ProtocolId:   0,
		ProtocolCode: 3, //close session
	})
	// Once: the session ends either way, a retransmission would only hit a closed socket.
	sc.sendOnce(sr)
}
