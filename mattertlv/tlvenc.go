package mattertlv

import (
	"bytes"
	"encoding/binary"
	"math"
)

const TYPE_UINT_1 = 4
const TYPE_UINT_2 = 5
const TYPE_UINT_4 = 6
const TYPE_UINT_8 = 7

// TLVBuffer is buffer used to serialize matter TLV into bytes.
type TLVBuffer struct {
	data bytes.Buffer
}

func (b *TLVBuffer) WriteRaw(raw []byte) {
	b.data.Write(raw)
}

func (b *TLVBuffer) Bytes() []byte {
	return b.data.Bytes()
}

func (b *TLVBuffer) writeControl(ctrl byte) {
	binary.Write(&b.data, binary.BigEndian, ctrl)
}

func (b *TLVBuffer) writeTagContentSpecific(tag byte) {
	binary.Write(&b.data, binary.BigEndian, tag)
}

func (b *TLVBuffer) WriteUInt(tag byte, typ int, val uint64) {
	var ctrl byte
	ctrl = 0x1 << 5
	ctrl = ctrl | byte(typ)
	b.data.WriteByte(ctrl)
	b.data.WriteByte(tag)
	switch typ {
	case TYPE_UINT_1:
		b.data.WriteByte(byte(val))
	case TYPE_UINT_2:
		binary.Write(&b.data, binary.LittleEndian, uint16(val))
	case TYPE_UINT_4:
		binary.Write(&b.data, binary.LittleEndian, uint32(val))
	case TYPE_UINT_8:
		binary.Write(&b.data, binary.LittleEndian, uint64(val))
	}
}
func (b *TLVBuffer) WriteUInt8(tag byte, val byte) {
	var ctrl byte
	ctrl = 0x1 << 5
	ctrl = ctrl | TYPE_UINT_1
	b.data.WriteByte(ctrl)
	b.data.WriteByte(tag)
	b.data.WriteByte(byte(val))
}

func (b *TLVBuffer) WriteUInt16(tag byte, val uint16) {
	var ctrl byte
	ctrl = 0x1 << 5
	ctrl = ctrl | TYPE_UINT_2
	b.data.WriteByte(ctrl)
	b.data.WriteByte(tag)
	binary.Write(&b.data, binary.LittleEndian, val)
}

func (b *TLVBuffer) WriteUInt32(tag byte, val uint32) {
	var ctrl byte
	ctrl = 0x1 << 5
	ctrl = ctrl | TYPE_UINT_4
	b.data.WriteByte(ctrl)
	b.data.WriteByte(tag)
	binary.Write(&b.data, binary.LittleEndian, val)
}

func (b *TLVBuffer) WriteUInt64(tag byte, val uint64) {
	var ctrl byte
	ctrl = 0x1 << 5
	ctrl = ctrl | TYPE_UINT_8
	b.data.WriteByte(ctrl)
	b.data.WriteByte(tag)
	binary.Write(&b.data, binary.LittleEndian, val)
}

func (b *TLVBuffer) WriteOctetString(tag byte, data []byte) {
	b.writeLengthPrefixed(true, tag, 0x10, data)
}

func (b *TLVBuffer) WriteUTF8String(tag byte, data []byte) {
	var ctrl byte
	ctrl = 0x1 << 5
	if len(data) > 0xff {
		ctrl = ctrl | 0x11
		b.data.WriteByte(ctrl)
		b.data.WriteByte(tag)
		var ln uint16
		ln = uint16(len(data))
		binary.Write(&b.data, binary.LittleEndian, ln)
	} else {
		ctrl = ctrl | 0x10
		b.data.WriteByte(ctrl)
		b.data.WriteByte(tag)
		b.data.WriteByte(byte(len(data)))
	}
	b.data.Write(data)
}

func (b *TLVBuffer) WriteBool(tag byte, val bool) {
	var ctrl byte
	ctrl = 0x1 << 5
	if val {
		ctrl = ctrl | 0x9
	} else {
		ctrl = ctrl | 0x8
	}
	b.data.WriteByte(ctrl)
	b.data.WriteByte(tag)
}

// WriteAnonStruct encodes start of structure without tag
func (b *TLVBuffer) WriteAnonStruct() {
	b.data.WriteByte(0x15)
}

// WriteAnonList encodes start of list without tag
func (b *TLVBuffer) WriteAnonList() {
	b.data.WriteByte(0x17)
}

// WriteAnonList encodes start of structure with specified tag
func (b *TLVBuffer) WriteStruct(tag byte) {
	b.data.WriteByte(0x35)
	b.data.WriteByte(tag)
}

// WriteArray encodes start of array with specified tag
func (b *TLVBuffer) WriteArray(tag byte) {
	b.data.WriteByte(0x36)
	b.data.WriteByte(tag)
}

// WriteList encodes start of list with specified tag
func (b *TLVBuffer) WriteList(tag byte) {
	b.data.WriteByte(0x37)
	b.data.WriteByte(tag)
}

// WriteList encodes end of structure.
// This is used to terminate also list and array.
func (b *TLVBuffer) WriteStructEnd() {
	b.data.WriteByte(0x18)
}

const tagContextSpecific byte = 0x1 << 5

func (b *TLVBuffer) writeHead(tagged bool, tag byte, elementType byte) {
	if tagged {
		b.data.WriteByte(tagContextSpecific | elementType)
		b.data.WriteByte(tag)
		return
	}
	b.data.WriteByte(elementType)
}

// writeLengthPrefixed picks the 1, 2 or 4 byte length form; baseType is the
// element type of the 1 byte form (0x0c UTF-8 string, 0x10 octet string).
func (b *TLVBuffer) writeLengthPrefixed(tagged bool, tag byte, baseType byte, data []byte) {
	switch {
	case len(data) <= 0xff:
		b.writeHead(tagged, tag, baseType)
		b.data.WriteByte(byte(len(data)))
	case len(data) <= 0xffff:
		b.writeHead(tagged, tag, baseType+1)
		binary.Write(&b.data, binary.LittleEndian, uint16(len(data)))
	default:
		b.writeHead(tagged, tag, baseType+2)
		binary.Write(&b.data, binary.LittleEndian, uint32(len(data)))
	}
	b.data.Write(data)
}

func (b *TLVBuffer) writeInt(tagged bool, tag byte, val int64) {
	switch {
	case val >= math.MinInt8 && val <= math.MaxInt8:
		b.writeHead(tagged, tag, 0x00)
		b.data.WriteByte(byte(val))
	case val >= math.MinInt16 && val <= math.MaxInt16:
		b.writeHead(tagged, tag, 0x01)
		binary.Write(&b.data, binary.LittleEndian, int16(val))
	case val >= math.MinInt32 && val <= math.MaxInt32:
		b.writeHead(tagged, tag, 0x02)
		binary.Write(&b.data, binary.LittleEndian, int32(val))
	default:
		b.writeHead(tagged, tag, 0x03)
		binary.Write(&b.data, binary.LittleEndian, val)
	}
}

func (b *TLVBuffer) writeUInt(tagged bool, tag byte, val uint64) {
	switch {
	case val <= math.MaxUint8:
		b.writeHead(tagged, tag, TYPE_UINT_1)
		b.data.WriteByte(byte(val))
	case val <= math.MaxUint16:
		b.writeHead(tagged, tag, TYPE_UINT_2)
		binary.Write(&b.data, binary.LittleEndian, uint16(val))
	case val <= math.MaxUint32:
		b.writeHead(tagged, tag, TYPE_UINT_4)
		binary.Write(&b.data, binary.LittleEndian, uint32(val))
	default:
		b.writeHead(tagged, tag, TYPE_UINT_8)
		binary.Write(&b.data, binary.LittleEndian, val)
	}
}

func (b *TLVBuffer) writeBool(tagged bool, tag byte, val bool) {
	if val {
		b.writeHead(tagged, tag, 0x09)
		return
	}
	b.writeHead(tagged, tag, 0x08)
}

func (b *TLVBuffer) writeFloat32(tagged bool, tag byte, val float32) {
	b.writeHead(tagged, tag, 0x0a)
	binary.Write(&b.data, binary.LittleEndian, val)
}

func (b *TLVBuffer) writeFloat64(tagged bool, tag byte, val float64) {
	b.writeHead(tagged, tag, 0x0b)
	binary.Write(&b.data, binary.LittleEndian, val)
}

// WriteInt encodes a signed integer in the smallest width that holds it.
func (b *TLVBuffer) WriteInt(tag byte, val int64)       { b.writeInt(true, tag, val) }
func (b *TLVBuffer) WriteFloat32(tag byte, val float32) { b.writeFloat32(true, tag, val) }
func (b *TLVBuffer) WriteFloat64(tag byte, val float64) { b.writeFloat64(true, tag, val) }
func (b *TLVBuffer) WriteNull(tag byte)                 { b.writeHead(true, tag, 0x14) }

// WriteString encodes a UTF-8 string element. WriteUTF8String predates it and
// emits an octet string, which existing callers rely on.
func (b *TLVBuffer) WriteString(tag byte, val string) {
	b.writeLengthPrefixed(true, tag, 0x0c, []byte(val))
}

// The WriteAnon* forms encode array elements, which carry no tag.
func (b *TLVBuffer) WriteAnonUInt(val uint64)         { b.writeUInt(false, 0, val) }
func (b *TLVBuffer) WriteAnonInt(val int64)           { b.writeInt(false, 0, val) }
func (b *TLVBuffer) WriteAnonBool(val bool)           { b.writeBool(false, 0, val) }
func (b *TLVBuffer) WriteAnonFloat32(val float32)     { b.writeFloat32(false, 0, val) }
func (b *TLVBuffer) WriteAnonFloat64(val float64)     { b.writeFloat64(false, 0, val) }
func (b *TLVBuffer) WriteAnonNull()                   { b.writeHead(false, 0, 0x14) }
func (b *TLVBuffer) WriteAnonArray()                  { b.writeHead(false, 0, 0x16) }
func (b *TLVBuffer) WriteAnonString(val string)       { b.writeLengthPrefixed(false, 0, 0x0c, []byte(val)) }
func (b *TLVBuffer) WriteAnonOctetString(data []byte) { b.writeLengthPrefixed(false, 0, 0x10, data) }
