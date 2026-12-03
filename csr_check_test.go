package gomat

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/tom-code/gomat/mattertlv"
)

func csrResponse(t *testing.T, nocsr, signature []byte) []byte {
	var b mattertlv.TLVBuffer
	b.WriteAnonStruct()
	b.WriteBool(0, false)
	b.WriteArray(1)
	b.WriteAnonStruct()
	b.WriteStruct(0)
	b.WriteList(0)
	b.WriteUInt16(0, 0)
	b.WriteStructEnd()
	b.WriteStruct(1)
	b.WriteOctetString(0, nocsr)
	b.WriteOctetString(1, signature)
	b.WriteStructEnd()
	b.WriteStructEnd()
	b.WriteStructEnd()
	b.WriteStructEnd()
	b.WriteStructEnd()
	return b.Bytes()
}

func TestCheckCSRSeesResponseAndNonceAndAbortsBeforeAddNOC(t *testing.T) {
	peer, sc := newFakePeer(t)
	nocsr, signature := []byte{0x15, 0x30, 0x01, 0x01, 0xAA, 0x18}, bytes.Repeat([]byte{7}, 64)
	refuse := errors.New("refused")
	var gotElements, gotSignature, gotNonce []byte
	done := make(chan error, 1)
	go func() {
		done <- addOperationalCredentials(sc, nil, 1, 2, TestVendorID, func(e, s, n []byte) error {
			gotElements, gotSignature, gotNonce = e, s, n
			return refuse
		})
	}()

	req := peer.next()
	body := bytes.NewBuffer(req.raw)
	var msg MessageHeader
	var proto ProtocolMessageHeader
	msg.Decode(body)
	proto.Decode(body)
	request, err := mattertlv.Decode(body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	sentNonce := request.GetOctetStringRec([]int{2, 0, 1, 0})
	peer.send(req.from, exchangeFlagsAcknowledge, INTERACTION_OPCODE_INVOKE_RSP, proto.ExchangeId, msg.MessageCounter, csrResponse(t, nocsr, signature))

	if err := <-done; !errors.Is(err, refuse) {
		t.Fatalf("addOperationalCredentials = %v, want the CheckCSR error", err)
	}
	if len(sentNonce) != 32 || !bytes.Equal(gotNonce, sentNonce) {
		t.Fatalf("CheckCSR nonce %x, CSRRequest sent %x", gotNonce, sentNonce)
	}
	if !bytes.Equal(gotElements, nocsr) || !bytes.Equal(gotSignature, signature) {
		t.Fatalf("CheckCSR got elements %x signature %x", gotElements, gotSignature)
	}
	for _, d := range peer.collect(100 * time.Millisecond) {
		if d.proto.Opcode == INTERACTION_OPCODE_INVOKE_REQ {
			t.Fatal("sent another invoke after CheckCSR refused")
		}
	}
}
