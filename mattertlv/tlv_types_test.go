package mattertlv

import (
	"bytes"
	"strings"
	"testing"
)

func decodeOne(t *testing.T, b *TLVBuffer) TlvItem {
	t.Helper()
	item, err := Decode(b.Bytes())
	if err != nil {
		t.Fatalf("decode % x: %v", b.Bytes(), err)
	}
	return item
}

func TestSignedIntRoundtrip(t *testing.T) {
	for _, v := range []int64{0, -1, 127, -128, -129, 32767, -32769, 1 << 40, -(1 << 40)} {
		var b TLVBuffer
		b.WriteAnonStruct()
		b.PutInt(true, 1, v)
		b.WriteStructEnd()
		item := decodeOne(t, &b).GetItemWithTag(1)
		if item == nil || !item.IsSigned() || int64(item.GetInt()) != v {
			t.Errorf("%d: got %+v", v, item)
		}
	}
}

func TestSignedIntUsesSmallestWidth(t *testing.T) {
	var b TLVBuffer
	b.PutInt(true, 1, -1)
	if want := []byte{0x20, 0x01, 0xff}; !bytes.Equal(b.Bytes(), want) {
		t.Errorf("got % x, want % x", b.Bytes(), want)
	}
}

func TestFloatRoundtrip(t *testing.T) {
	var b TLVBuffer
	b.WriteAnonStruct()
	b.PutFloat32(true, 1, 1.5)
	b.PutFloat64(true, 2, -2.25)
	b.WriteStructEnd()
	item := decodeOne(t, &b)
	if f := item.GetItemWithTag(1); f == nil || f.Type != TypeFloat || f.GetFloat() != 1.5 {
		t.Errorf("float32: %+v", f)
	}
	if f := item.GetItemWithTag(2); f == nil || f.Type != TypeFloat || f.GetFloat() != -2.25 {
		t.Errorf("float64: %+v", f)
	}
}

// A float used to abort decoding, which lost every field of the report.
func TestFloatBetweenIntegersKeepsNeighbours(t *testing.T) {
	var b TLVBuffer
	b.WriteAnonStruct()
	b.WriteUInt8(0, 7)
	b.PutFloat32(true, 1, 0.5)
	b.WriteUInt8(2, 9)
	b.WriteStructEnd()
	item := decodeOne(t, &b)
	if item.GetItemWithTag(0).GetInt() != 7 || item.GetItemWithTag(2).GetInt() != 9 {
		t.Errorf("neighbours lost: %+v", item)
	}
}

func TestStringRoundtrip(t *testing.T) {
	for _, n := range []int{0, 5, 255, 300, 70000} {
		s := strings.Repeat("ä", n/2) + strings.Repeat("x", n%2)
		var b TLVBuffer
		b.WriteAnonStruct()
		b.PutString(true, 1, s)
		b.WriteStructEnd()
		item := decodeOne(t, &b).GetItemWithTag(1)
		if item == nil || item.Type != TypeUTF8String || item.GetString() != s {
			t.Errorf("len %d: type %v, got len %d", n, item.Type, len(item.GetString()))
		}
	}
}

func TestOctetStringLongerThan16Bit(t *testing.T) {
	data := bytes.Repeat([]byte{0xab}, 70000)
	var b TLVBuffer
	b.WriteAnonStruct()
	b.WriteOctetString(1, data)
	b.WriteStructEnd()
	item := decodeOne(t, &b).GetItemWithTag(1)
	if item == nil || item.Type != TypeOctetString || !bytes.Equal(item.GetOctetString(), data) {
		t.Errorf("octet string of %d bytes did not round-trip", len(data))
	}
}

func TestNullRoundtrip(t *testing.T) {
	var b TLVBuffer
	b.WriteAnonStruct()
	b.PutNull(true, 3)
	b.WriteStructEnd()
	if item := decodeOne(t, &b).GetItemWithTag(3); item == nil || item.Type != TypeNull {
		t.Errorf("got %+v", item)
	}
}

func TestAnonymousArrayElements(t *testing.T) {
	var b TLVBuffer
	b.WriteAnonStruct()
	b.WriteArray(0)
	b.PutUInt(false, 0, 300)
	b.PutInt(false, 0, -2)
	b.PutBool(false, 0, true)
	b.PutString(false, 0, "hi")
	b.PutOctetString(false, 0, []byte{1, 2})
	b.PutNull(false, 0)
	b.PutFloat32(false, 0, 1.5)
	b.PutFloat64(false, 0, 2.5)
	b.PutArray(false, 0)
	b.PutUInt(false, 0, 1)
	b.WriteStructEnd()
	b.WriteStructEnd()
	b.WriteStructEnd()
	children := decodeOne(t, &b).GetItemWithTag(0).GetChild()
	if len(children) != 9 {
		t.Fatalf("got %d elements, want 9", len(children))
	}
	if children[0].GetUint64() != 300 || children[1].GetInt() != -2 || !children[2].GetBool() ||
		children[3].GetString() != "hi" || !bytes.Equal(children[4].GetOctetString(), []byte{1, 2}) ||
		children[5].Type != TypeNull || children[6].GetFloat() != 1.5 || children[7].GetFloat() != 2.5 ||
		len(children[8].GetChild()) != 1 {
		t.Errorf("elements: %+v", children)
	}
}

func TestDumpToStringShowsFloat(t *testing.T) {
	var b TLVBuffer
	b.PutFloat32(true, 2, 12.5)
	var out strings.Builder
	decodeOne(t, &b).DumpToString(&out, 0)
	if !strings.Contains(out.String(), "12.5") {
		t.Errorf("dump lacks the float value: %q", out.String())
	}
}
