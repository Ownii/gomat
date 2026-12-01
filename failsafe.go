package gomat

import (
	"fmt"
	"log"
	"time"

	"github.com/tom-code/gomat/mattertlv"
)

const (
	generalCommissioningCluster = 0x30
	basicCommissioningInfoAttr  = 0x1
	armFailSafeCommand          = 0x0
	commissioningCompleteCmd    = 0x4
)

// failSafeReadTimeout follows Core 5.5.1: while the fail-safe is armed, no cluster operation may
// time out before 30 s.
const failSafeReadTimeout = 30 * time.Second

// defaultFailSafeSeconds is what the device arms on its own after PASE (Core 5.5 step 6).
const defaultFailSafeSeconds = 60

// CommissioningErrorCode is the ErrorCode of a General Commissioning response (Core 11.10.5.1).
type CommissioningErrorCode int

const (
	CommissioningOK CommissioningErrorCode = iota
	CommissioningValueOutsideRange
	CommissioningInvalidAuthentication
	CommissioningNoFailSafe
	CommissioningBusyWithOtherAdmin
	CommissioningRequiredTCNotAccepted
	CommissioningTCAcknowledgementsNotReceived
	CommissioningTCMinVersionNotMet
)

var commissioningErrorNames = [...]string{
	"OK", "ValueOutsideRange", "InvalidAuthentication", "NoFailSafe", "BusyWithOtherAdmin",
	"RequiredTCNotAccepted", "TCAcknowledgementsNotReceived", "TCMinVersionNotMet",
}

func (c CommissioningErrorCode) String() string {
	if c >= 0 && int(c) < len(commissioningErrorNames) {
		return commissioningErrorNames[c]
	}
	return fmt.Sprintf("CommissioningError(%d)", int(c))
}

// GeneralCommissioningError is a non-OK ErrorCode returned by ArmFailSafe or CommissioningComplete.
type GeneralCommissioningError struct {
	Command   string
	Code      CommissioningErrorCode
	DebugText string
}

func (e *GeneralCommissioningError) Error() string {
	msg := fmt.Sprintf("%s rejected: %s (%d)", e.Command, e.Code, int(e.Code))
	if e.DebugText != "" {
		msg += ": " + e.DebugText
	}
	return msg
}

func readFailSafeExpiry(sc *SecureChannel) uint16 {
	sc.Send(EncodeIMReadRequest(0, generalCommissioningCluster, basicCommissioningInfoAttr))
	resp, err := sc.Receive()
	if err != nil {
		return defaultFailSafeSeconds
	}
	return failSafeExpiryFrom(resp.Tlv)
}

// failSafeExpiryFrom takes FailSafeExpiryLengthSeconds out of the ReportData of a
// BasicCommissioningInfo read.
func failSafeExpiryFrom(report mattertlv.TlvItem) uint16 {
	seconds, err := report.GetIntRec([]int{1, 0, 1, 2, 0})
	if err != nil || seconds == 0 || seconds > 0xffff {
		return defaultFailSafeSeconds
	}
	return uint16(seconds)
}

func armFailSafe(sc *SecureChannel, seconds uint16) error {
	var payload mattertlv.TLVBuffer
	payload.WriteUInt16(0, seconds)
	payload.WriteUInt64(1, 0) // breadcrumb
	return invokeGeneralCommissioning(sc, "ArmFailSafe", armFailSafeCommand, payload.Bytes())
}

func commissioningComplete(sc *SecureChannel) error {
	return invokeGeneralCommissioning(sc, "CommissioningComplete", commissioningCompleteCmd, nil)
}

// disarmFailSafe expires the fail-safe at once so the device accepts a new PASE without waiting
// for the timer (Core 5.5.1). Best effort: the device cleans up on expiry anyway, so a lost
// answer must not keep the caller waiting the full fail-safe read timeout.
func disarmFailSafe(pase *SecureChannel) {
	pase.ReadTimeout = DefaultReadTimeout
	if err := armFailSafe(pase, 0); err != nil {
		log.Printf("disarming fail-safe after aborted commissioning: %v", err)
	}
}

func invokeGeneralCommissioning(sc *SecureChannel, name string, command uint32, payload []byte) error {
	sc.Send(EncodeIMInvokeRequest(0, generalCommissioningCluster, command, payload, false, randomUint16()))
	resp, err := sc.Receive()
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return generalCommissioningResult(name, resp.Tlv)
}

// generalCommissioningResult reads an InvokeResponse that carries either the command's response
// (ErrorCode, DebugText) or a plain IM status.
func generalCommissioningResult(name string, resp mattertlv.TlvItem) error {
	if fields := resp.GetItemRec([]int{1, 0, 0, 1}); fields != nil {
		code, err := fields.GetIntRec([]int{0})
		if err != nil {
			return fmt.Errorf("%s: response without ErrorCode", name)
		}
		if code == 0 {
			return nil
		}
		var debugText string
		if text := fields.GetItemWithTag(1); text != nil {
			debugText = text.GetString()
		}
		return &GeneralCommissioningError{Command: name, Code: CommissioningErrorCode(code), DebugText: debugText}
	}
	if status, err := resp.GetIntRec([]int{1, 0, 1, 1, 0}); err == nil {
		return fmt.Errorf("%s: IM status 0x%02x", name, status)
	}
	return fmt.Errorf("%s: unexpected response", name)
}
