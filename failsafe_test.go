package gomat

import (
	"errors"
	"strings"
	"testing"

	"github.com/tom-code/gomat/mattertlv"
)

func decode(t *testing.T, b mattertlv.TLVBuffer) mattertlv.TlvItem {
	t.Helper()
	item, err := mattertlv.Decode(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return item
}

func commandResponse(t *testing.T, code uint8, debugText string) mattertlv.TlvItem {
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
	b.WriteUInt8(0, code)
	if debugText != "" {
		b.PutString(true, 1, debugText)
	}
	b.WriteStructEnd()
	b.WriteStructEnd()
	b.WriteStructEnd()
	b.WriteStructEnd()
	b.WriteStructEnd()
	return decode(t, b)
}

func statusResponse(t *testing.T, status uint8) mattertlv.TlvItem {
	var b mattertlv.TLVBuffer
	b.WriteAnonStruct()
	b.WriteBool(0, false)
	b.WriteArray(1)
	b.WriteAnonStruct()
	b.WriteStruct(1)
	b.WriteList(0)
	b.WriteStructEnd()
	b.WriteStruct(1)
	b.WriteUInt8(0, status)
	b.WriteStructEnd()
	b.WriteStructEnd()
	b.WriteStructEnd()
	b.WriteStructEnd()
	b.WriteStructEnd()
	return decode(t, b)
}

func basicCommissioningInfoReport(t *testing.T, seconds *uint16) mattertlv.TlvItem {
	var b mattertlv.TLVBuffer
	b.WriteAnonStruct()
	b.WriteArray(1)
	b.WriteAnonStruct()
	b.WriteStruct(1)
	b.WriteUInt32(0, 1)
	b.WriteList(1)
	b.WriteStructEnd()
	b.WriteStruct(2)
	if seconds != nil {
		b.WriteUInt16(0, *seconds)
	}
	b.WriteUInt16(1, 900)
	b.WriteStructEnd()
	b.WriteStructEnd()
	b.WriteStructEnd()
	b.WriteStructEnd()
	b.WriteStructEnd()
	return decode(t, b)
}

func TestGeneralCommissioningResultAcceptsOK(t *testing.T) {
	if err := generalCommissioningResult("ArmFailSafe", commandResponse(t, 0, "")); err != nil {
		t.Fatal(err)
	}
}

func TestGeneralCommissioningErrorReachesCallerThroughCommissionError(t *testing.T) {
	err := generalCommissioningResult("ArmFailSafe", commandResponse(t, 4, "other fabric"))
	wrapped := error(&CommissionError{Step: StepCredentials, Err: err})

	var gcErr *GeneralCommissioningError
	if !errors.As(wrapped, &gcErr) {
		t.Fatalf("errors.As failed for %v", wrapped)
	}
	if gcErr.Code != CommissioningBusyWithOtherAdmin || gcErr.DebugText != "other fabric" {
		t.Fatalf("got %+v", gcErr)
	}
	want := "commissioning failed during credentials: ArmFailSafe rejected: BusyWithOtherAdmin (4): other fabric"
	if wrapped.Error() != want {
		t.Fatalf("got %q, want %q", wrapped.Error(), want)
	}
}

func TestGeneralCommissioningResultReportsIMStatus(t *testing.T) {
	err := generalCommissioningResult("ArmFailSafe", statusResponse(t, 0x81))
	if err == nil || !strings.Contains(err.Error(), "IM status 0x81") {
		t.Fatalf("got %v", err)
	}
}

func TestFailSafeExpiryFromBasicCommissioningInfo(t *testing.T) {
	seconds := func(v uint16) *uint16 { return &v }
	cases := []struct {
		name string
		in   *uint16
		want uint16
	}{
		{"device value", seconds(120), 120},
		{"zero falls back", seconds(0), defaultFailSafeSeconds},
		{"missing falls back", nil, defaultFailSafeSeconds},
	}
	for _, c := range cases {
		if got := failSafeExpiryFrom(basicCommissioningInfoReport(t, c.in)); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}
