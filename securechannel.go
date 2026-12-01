package gomat

import (
	"bytes"
	"crypto/aes"
	"encoding/binary"
	"fmt"
	"net"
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
	}, nil
}

func (sc *SecureChannel) Receive() (DecodedGeneric, error) {
	if sc.ReadTimeout > 0 {
		sc.Udp.Udp.SetReadDeadline(time.Now().Add(sc.ReadTimeout))
	}
	data, err := sc.Udp.receive()
	if err != nil {
		return DecodedGeneric{}, err
	}
	decode_buffer := bytes.NewBuffer(data)
	var out DecodedGeneric
	out.MessageHeader.Decode(decode_buffer)
	add := data[:len(data)-decode_buffer.Len()]
	proto := decode_buffer.Bytes()

	if len(sc.decrypt_key) > 0 {
		nonce := make_nonce3(out.MessageHeader.MessageCounter, sc.remote_node)
		c, err := aes.NewCipher(sc.decrypt_key)
		if err != nil {
			return DecodedGeneric{}, err
		}
		ccm, err := ccm.NewCCM(c, 16, len(nonce))
		if err != nil {
			return DecodedGeneric{}, err
		}
		ciphertext := proto
		decbuf := []byte{}
		outx, err := ccm.Open(decbuf, nonce, ciphertext, add)
		if err != nil {
			return DecodedGeneric{}, err
		}

		decoder := bytes.NewBuffer(outx)

		out.ProtocolHeader.Decode(decoder)
		if len(decoder.Bytes()) > 0 {
			tlvdata := make([]byte, decoder.Len())
			n, _ := decoder.Read(tlvdata)
			out.Payload = tlvdata[:n]
		}
	} else {
		out.ProtocolHeader.Decode(decode_buffer)
		if len(decode_buffer.Bytes()) > 0 {
			tlvdata := make([]byte, decode_buffer.Len())
			n, _ := decode_buffer.Read(tlvdata)
			out.Payload = tlvdata[:n]
		}
	}

	if out.ProtocolHeader.ProtocolId == 0 {
		if out.ProtocolHeader.Opcode == SEC_CHAN_OPCODE_ACK { // standalone ack
			return sc.Receive()
		}
	}

	ack := ackGen(out.ProtocolHeader, out.MessageHeader.MessageCounter)
	sc.Send(ack)

	if out.ProtocolHeader.ProtocolId == 0 {
		if out.ProtocolHeader.Opcode == SEC_CHAN_OPCODE_STATUS_REP { // status report
			buf := bytes.NewBuffer(out.Payload)
			binary.Read(buf, binary.LittleEndian, &out.StatusReport.GeneralCode)
			binary.Read(buf, binary.LittleEndian, &out.StatusReport.ProtocolId)
			binary.Read(buf, binary.LittleEndian, &out.StatusReport.ProtocolCode)
			return out, nil
		}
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

// Send sends Protocol Message via secure channel. It creates Matter Message by adding Message Header.
// Protocol Message is aes-ccm encrypted when channel does have encryption keys.
// When encryption keys are empty plain Message is sent.
func (sc *SecureChannel) Send(data []byte) error {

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
	} else {
		header_slice := buffer.Bytes()
		add2 := make([]byte, len(header_slice))
		copy(add2, header_slice)

		nonce := make_nonce3(counter, sc.local_node)

		c, err := aes.NewCipher(sc.encrypt_key)
		if err != nil {
			return err
		}
		ccm, err := ccm.NewCCM(c, 16, len(nonce))
		if err != nil {
			return err
		}
		CipherText := ccm.Seal(nil, nonce, data, add2)
		buffer.Write(CipherText)
	}

	err := sc.Udp.send(buffer.Bytes())
	return err
}

// Close secure channel. Send close session message to remote end and relase UDP port.
func (sc *SecureChannel) Close() {
	if sc.Udp == nil || sc.Udp.Udp == nil {
		return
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
	sc.Send(sr)
}
