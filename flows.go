package gomat

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"log"
	"net"

	"github.com/tom-code/gomat/mattertlv"
)

// Spake2pExchange establishes secure session using PASE (Passcode-Authenticated Session Establishment).
// This uses SPAKE2+ protocol
func Spake2pExchange(pin int, udp *udpChannel) (SecureChannel, error) {
	exchange := randomUint16()
	secure_channel := SecureChannel{
		Udp:         udp,
		session:     0,
		Counter:     randomUint32(),
		ReadTimeout: DefaultReadTimeout,
		mrp:         newMRPSession(),
	}

	pbkdf_request := pBKDFParamRequest(exchange)
	secure_channel.Send(pbkdf_request)

	pbkdf_responseS, err := secure_channel.Receive()
	if err != nil {
		return SecureChannel{}, fmt.Errorf("pbkdf response not received: %s", err.Error())
	}
	if pbkdf_responseS.ProtocolHeader.Opcode != SEC_CHAN_OPCODE_PBKDF_RESP {
		return SecureChannel{}, fmt.Errorf("SEC_CHAN_OPCODE_PBKDF_RESP not received")
	}
	pbkdf_response_salt := pbkdf_responseS.Tlv.GetOctetStringRec([]int{4, 2})
	pbkdf_response_iterations, err := pbkdf_responseS.Tlv.GetIntRec([]int{4, 1})
	if err != nil {
		return SecureChannel{}, fmt.Errorf("can't get pbkdf_response_iterations")
	}
	pbkdf_response_session, err := pbkdf_responseS.Tlv.GetIntRec([]int{3})
	if err != nil {
		return SecureChannel{}, fmt.Errorf("can't get pbkdf_response_session")
	}

	sctx := NewSpaceCtx()
	sctx.Gen_w(pin, pbkdf_response_salt, int(pbkdf_response_iterations))
	sctx.Gen_random_X()
	sctx.Calc_X()

	pake1 := pake1ParamRequest(exchange, sctx.X.As_bytes())
	secure_channel.Send(pake1)

	pake2s, err := secure_channel.Receive()
	if err != nil {
		return SecureChannel{}, fmt.Errorf("pake2 not received: %s", err.Error())
	}
	if pake2s.ProtocolHeader.Opcode != SEC_CHAN_OPCODE_PAKE2 {
		return SecureChannel{}, fmt.Errorf("SEC_CHAN_OPCODE_PAKE2 not received")
	}
	//pake2s.tlv.Dump(1)
	pake2_pb := pake2s.Tlv.GetOctetStringRec([]int{1})

	sctx.Y.from_bytes(pake2_pb)
	sctx.calc_ZV()
	ttseed := []byte("CHIP PAKE V1 Commissioning")
	ttseed = append(ttseed, pbkdf_request[6:]...) // 6 is size of proto header
	ttseed = append(ttseed, pbkdf_responseS.Payload...)
	err = sctx.calc_hash(ttseed)
	if err != nil {
		return SecureChannel{}, err
	}

	pake3 := pake3ParamRequest(exchange, sctx.cA)
	secure_channel.Send(pake3)

	status_report, err := secure_channel.Receive()
	if err != nil {
		return SecureChannel{}, err
	}
	if status_report.StatusReport.ProtocolCode != 0 {
		return SecureChannel{}, fmt.Errorf("pake3 is not success code: %d", status_report.StatusReport.ProtocolCode)
	}

	// A new value: the handshake's retransmission timers still hold &secure_channel.
	pase := SecureChannel{
		Udp:          udp,
		decrypt_key:  sctx.decrypt_key,
		encrypt_key:  sctx.encrypt_key,
		remote_node:  []byte{0, 0, 0, 0, 0, 0, 0, 0},
		local_node:   []byte{0, 0, 0, 0, 0, 0, 0, 0},
		session:      int(pbkdf_response_session),
		ReadTimeout:  DefaultReadTimeout,
		mrp:          newSecureMRPSession(),
		localSession: paseLocalSession,

		AttestationChallenge: sctx.challenge,
	}
	return pase, nil
}

// SigmaExhange establishes secure session using CASE (Certificate Authenticated Session Establishment)
func SigmaExchange(fabric *Fabric, controller_id uint64, device_id uint64, secure_channel SecureChannel) (SecureChannel, error) {

	controller_privkey, _ := ecdh.P256().GenerateKey(rand.Reader)
	sigma_context := sigmaContext{
		session_privkey: controller_privkey,
		exchange:        randomUint16(),
	}
	sigma_context.genSigma1(fabric, device_id)
	sigma1 := genSigma1Req2(sigma_context.sigma1payload, sigma_context.exchange)
	secure_channel.Send(sigma1)

	var err error
	sigma_context.sigma2dec, err = secure_channel.Receive()
	if err != nil {
		return SecureChannel{}, err
	}
	if (sigma_context.sigma2dec.ProtocolHeader.ProtocolId == ProtocolIdSecureChannel) &&
		(sigma_context.sigma2dec.ProtocolHeader.Opcode == SEC_CHAN_OPCODE_STATUS_REP) {
		return SecureChannel{}, fmt.Errorf("sigma2 not received. status: %x %x", sigma_context.sigma2dec.StatusReport.GeneralCode,
			sigma_context.sigma2dec.StatusReport.ProtocolCode)
	}
	if sigma_context.sigma2dec.ProtocolHeader.Opcode != 0x31 {
		return SecureChannel{}, fmt.Errorf("sigma2 not received")
	}

	sigma_context.controller_key, err = fabric.CertificateManager.GetPrivkey(controller_id)
	if err != nil {
		return SecureChannel{}, err
	}
	controller_cert, err := fabric.CertificateManager.GetCertificate(controller_id)
	if err != nil {
		return SecureChannel{}, err
	}
	sigma_context.controller_matter_certificate = SerializeCertificateIntoMatter(fabric, controller_cert)

	to_send, err := sigma_context.sigma3(fabric)
	if err != nil {
		return SecureChannel{}, err
	}
	secure_channel.Send(to_send)

	sigma_result, err := secure_channel.Receive()
	if err != nil {
		return SecureChannel{}, err
	}
	if sigma_result.ProtocolHeader.Opcode != SEC_CHAN_OPCODE_STATUS_REP {
		return SecureChannel{}, fmt.Errorf("unexpected message (opcode:0x%x)", sigma_result.ProtocolHeader.Opcode)
	}
	if !sigma_result.StatusReport.IsOk() {
		return SecureChannel{}, fmt.Errorf("sigma result is not ok %d %d %d",
			sigma_result.StatusReport.GeneralCode,
			sigma_result.StatusReport.ProtocolId, sigma_result.StatusReport.ProtocolCode)
	}

	// A copy: the handshake's retransmission timers still hold &secure_channel.
	operational := secure_channel
	operational.decrypt_key = sigma_context.r2ikey
	operational.encrypt_key = sigma_context.i2rkey
	operational.remote_node = id_to_bytes(device_id)
	operational.local_node = id_to_bytes(controller_id)
	operational.session = sigma_context.session
	operational.mrp = newSecureMRPSession()
	operational.localSession = caseLocalSession
	return operational, nil
}

// Commission performs commissioning procedure on device with device_ip ip address
//   - fabric is fabric object with approriate certificate authority
//   - pin is passcode used for device pairing
//   - controller_id is identifier of node whioch will be owner/admin of this device
//   - device_id_id is identifier of "new" device
func Commission(fabric *Fabric, device_ip net.IP, pin int, controller_id, device_id uint64) error {
	return CommissionWithProgress(fabric, device_ip, pin, controller_id, device_id, nil)
}

// CommissionStep names a stage of the commissioning flow.
type CommissionStep string

const (
	StepPASE        CommissionStep = "pase"
	StepCredentials CommissionStep = "credentials"
	StepCASE        CommissionStep = "case"
	StepComplete    CommissionStep = "completing"
)

// CommissionError carries the step during which commissioning failed.
type CommissionError struct {
	Step CommissionStep
	Err  error
}

func (e *CommissionError) Error() string {
	return fmt.Sprintf("commissioning failed during %s: %v", e.Step, e.Err)
}

func (e *CommissionError) Unwrap() error { return e.Err }

// CommissionWithProgress works like Commission, but calls progress (if not nil) whenever
// a new step starts. A failure is returned as *CommissionError.
func CommissionWithProgress(fabric *Fabric, device_ip net.IP, pin int, controller_id, device_id uint64, progress func(CommissionStep)) error {
	return CommissionAtPort(fabric, device_ip, 5540, pin, controller_id, device_id, progress)
}

// CommissionAtPort works like CommissionWithProgress for a device listening on
// another port than 5540, e.g. a Matterbridge child bridge.
func CommissionAtPort(fabric *Fabric, device_ip net.IP, port int, pin int, controller_id, device_id uint64, progress func(CommissionStep)) error {
	return CommissionAtPortWith(fabric, device_ip, port, pin, controller_id, device_id, progress, CommissionOptions{})
}

// TestVendorID is Test Vendor #1 (Core 2.5.2), the AdminVendorId of a commissioner without its own
// vendor ID.
const TestVendorID uint16 = 0xFFF1

// CommissionOptions sets AddNOC's AdminVendorId and lets the caller run its own steps on the PASE
// session (Core 5.5). An error from a hook aborts the commissioning.
type CommissionOptions struct {
	AdminVendorID uint16                          // 0 means TestVendorID
	Configure     func(pase *SecureChannel) error // after ArmFailSafe, before CSRRequest (step 8)
	AfterAddNOC   func(pase *SecureChannel) error // after AddNOC, before CASE (step 13)
	// CheckCSR validates the CSRResponse (Core 6.4.6.1) before the NOC is issued.
	CheckCSR func(nocsrElements, attestationSignature, csrNonce []byte) error
}

// CommissionAtPortWith works like CommissionAtPort with the given options.
func CommissionAtPortWith(fabric *Fabric, device_ip net.IP, port int, pin int, controller_id, device_id uint64, progress func(CommissionStep), opts CommissionOptions) error {
	step := StepPASE
	enter := func(s CommissionStep) {
		step = s
		if progress != nil {
			progress(s)
		}
	}
	if err := commission(fabric, device_ip, port, pin, controller_id, device_id, enter, opts); err != nil {
		return &CommissionError{Step: step, Err: err}
	}
	return nil
}

func commission(fabric *Fabric, device_ip net.IP, port int, pin int, controller_id, device_id uint64, enter func(CommissionStep), opts CommissionOptions) (err error) {
	enter(StepPASE)
	if controller_id == device_id {
		return fmt.Errorf("controller_id and device_id must be different (both are %d); "+
			"SignCertificate for the device would overwrite the controller's certificate", controller_id)
	}

	udp, err := startUdpChannel(device_ip, port, 55555)
	if err != nil {
		return err
	}
	defer udp.Udp.Close()

	pase, err := Spake2pExchange(pin, udp)
	if err != nil {
		return err
	}
	pase.ReadTimeout = failSafeReadTimeout
	var operational *SecureChannel
	defer func() {
		if err != nil {
			disarmFailSafe(&pase)
			pase.closeSession()
		}
		if operational != nil {
			operational.closeSession()
		}
	}()

	enter(StepCredentials)
	if err := armFailSafe(&pase, readFailSafeExpiry(&pase)); err != nil {
		return err
	}
	if opts.Configure != nil {
		if err := opts.Configure(&pase); err != nil {
			return err
		}
	}
	vendorID := opts.AdminVendorID
	if vendorID == 0 {
		vendorID = TestVendorID
	}
	if err := addOperationalCredentials(&pase, fabric, controller_id, device_id, vendorID, opts.CheckCSR); err != nil {
		return err
	}
	if opts.AfterAddNOC != nil {
		if err := opts.AfterAddNOC(&pase); err != nil {
			return err
		}
	}

	enter(StepCASE)
	unsecured := SecureChannel{Udp: udp, Counter: randomUint32(), ReadTimeout: failSafeReadTimeout, mrp: newMRPSession()}
	case_channel, err := SigmaExchange(fabric, controller_id, device_id, unsecured)
	if err != nil {
		return err
	}
	operational = &case_channel

	enter(StepComplete)
	if err := commissioningComplete(operational); err != nil {
		return err
	}
	log.Printf("commissioning OK\n")
	return nil
}

// addOperationalCredentials runs CSRRequest, AddTrustedRootCertificate and AddNOC.
func addOperationalCredentials(secure_channel *SecureChannel, fabric *Fabric, controller_id, device_id uint64, admin_vendor_id uint16, checkCSR func(nocsrElements, attestationSignature, csrNonce []byte) error) error {
	csrNonce := CreateRandomBytes(32)
	var tlvb mattertlv.TLVBuffer
	tlvb.WriteOctetString(0, csrNonce)
	to_send := EncodeIMInvokeRequest(0, 0x3e, 4, tlvb.Bytes(), false, randomUint16())
	secure_channel.Send(to_send)

	csr_resp, err := secure_channel.Receive()
	if err != nil {
		return err
	}

	nocsr := csr_resp.Tlv.GetOctetStringRec([]int{1, 0, 0, 1, 0})
	if len(nocsr) == 0 {
		return fmt.Errorf("nocsr not received")
	}
	if checkCSR != nil {
		if err := checkCSR(nocsr, csr_resp.Tlv.GetOctetStringRec([]int{1, 0, 0, 1, 1}), csrNonce); err != nil {
			return err
		}
	}
	tlv2, err := mattertlv.Decode(nocsr)
	if err != nil {
		return fmt.Errorf("TLV decode CSR: %w", err)
	}
	csr := tlv2.GetOctetStringRec([]int{1})
	csrp, err := x509.ParseCertificateRequest(csr)
	if err != nil {
		return err
	}

	//AddTrustedRootCertificate
	var tlv4 mattertlv.TLVBuffer
	tlv4.WriteOctetString(0, SerializeCertificateIntoMatter(fabric, fabric.CertificateManager.GetCaCertificate()))
	to_send = EncodeIMInvokeRequest(0, 0x3e, 0xb, tlv4.Bytes(), false, randomUint16())
	secure_channel.Send(to_send)

	resp, err := secure_channel.Receive()
	if err != nil {
		return err
	}
	resp_status := ParseImInvokeResponse(&resp.Tlv)
	if resp_status != 0 {
		return fmt.Errorf("unexpected status to AddTrustedRootCertificate %d", resp_status)
	}

	noc_x509, err := fabric.CertificateManager.SignCertificate(csrp.PublicKey.(*ecdsa.PublicKey), device_id)
	if err != nil {
		return err
	}
	noc_matter := SerializeCertificateIntoMatter(fabric, noc_x509)
	//AddNOC
	var tlv5 mattertlv.TLVBuffer
	tlv5.WriteOctetString(0, noc_matter)
	tlv5.WriteOctetString(2, fabric.ipk) //ipk
	tlv5.WriteUInt64(3, controller_id)   // admin subject !
	tlv5.WriteUInt16(4, admin_vendor_id)
	to_send = EncodeIMInvokeRequest(0, 0x3e, 0x6, tlv5.Bytes(), false, randomUint16())

	secure_channel.Send(to_send)

	resp, err = secure_channel.Receive()
	if err != nil {
		return err
	}
	resp_status_add_noc, err := resp.Tlv.GetIntRec([]int{1, 0, 0, 1, 0})
	if err != nil {
		return fmt.Errorf("error during AddNOC %s", err.Error())
	}
	if resp_status_add_noc != 0 {
		return fmt.Errorf("unexpected status to AddNOC %d", resp_status_add_noc)
	}
	return nil
}

func ConnectDevice(device_ip net.IP, port int, fabric *Fabric, device_id, admin_id uint64) (SecureChannel, error) {
	var secure_channel SecureChannel
	var err error
	if secure_channel, err = StartSecureChannel(device_ip, port, 55555); err != nil {
		return SecureChannel{}, err
	}
	if secure_channel, err = SigmaExchange(fabric, admin_id, device_id, secure_channel); err != nil {
		return SecureChannel{}, err
	}
	return secure_channel, nil
}
