package tunnel

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
)

// HAP-style TLV used by Remote Pairing. See Accessory SDK PairingUtils.c.

type tlvType uint8

const (
	pairStateStartRequest  = byte(0x01)
	pairStateVerifyRequest = byte(0x03)
)

const (
	typeMethod        = tlvType(0x00)
	typeIdentifier    = tlvType(0x01)
	typeSalt          = tlvType(0x02)
	typePublicKey     = tlvType(0x03)
	typeProof         = tlvType(0x04)
	typeEncryptedData = tlvType(0x05)
	typeState         = tlvType(0x06)
	typeError         = tlvType(0x07)
	typeSignature     = tlvType(0x0A)
	typeInfo          = tlvType(0x11)
)

type tlvBuffer struct {
	buf *bytes.Buffer
}

func newTlvBuffer() tlvBuffer {
	return tlvBuffer{buf: bytes.NewBuffer(nil)}
}

func (b tlvBuffer) writeData(t tlvType, data []byte) {
	if len(data) > math.MaxUint8 {
		b.buf.WriteByte(byte(t))
		b.buf.WriteByte(byte(math.MaxUint8))
		_, _ = b.buf.Write(data[:math.MaxUint8])
		b.writeData(t, data[math.MaxUint8:])
		return
	}
	b.buf.WriteByte(byte(t))
	b.buf.WriteByte(byte(len(data)))
	_, _ = b.buf.Write(data)
}

func (b tlvBuffer) writeByte(t tlvType, v uint8) {
	b.writeData(t, []byte{v})
}

func (b tlvBuffer) bytes() []byte {
	return b.buf.Bytes()
}

type tlvReader []byte

func (r tlvReader) readCoalesced(t tlvType) ([]byte, error) {
	reader := bytes.NewReader(r)
	buf := bytes.NewBuffer(nil)
	for {
		chunkType, err := reader.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		l, err := reader.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("readCoalesced: length: %w", err)
		}
		dst := io.Writer(io.Discard)
		if tlvType(chunkType) == t {
			dst = buf
		}
		if _, err = io.CopyN(dst, reader, int64(l)); err != nil {
			return nil, fmt.Errorf("readCoalesced: failed to read %d bytes: %w", l, err)
		}
	}
	return buf.Bytes(), nil
}

type tlvError byte

var tlvErrorNames = [...]string{"reserved0", "unknown", "authentication", "backoff", "unknownpeer", "maxpeers", "maxtries"}

func (e tlvError) Error() string {
	if int(e) >= 0 && int(e) < len(tlvErrorNames) {
		return "remote pairing tlv error: " + tlvErrorNames[e]
	}
	return fmt.Sprintf("remote pairing tlv error: unknown code %d", e)
}
