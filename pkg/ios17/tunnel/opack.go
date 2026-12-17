package tunnel

import (
	"bytes"
	"fmt"
	"io"
)

// encodeOpack encodes the small string/data dictionaries Remote Pairing sends
// as the host info blob. Only the types used by that blob are implemented.
func encodeOpack(m map[string]interface{}) ([]byte, error) {
	buf := bytes.NewBuffer(nil)
	if err := encodeOpackDict(buf, m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeOpackDict(w io.Writer, d map[string]interface{}) error {
	if len(d) > 0xF {
		return fmt.Errorf("opack: dictionary length %d exceeds 0xF", len(d))
	}
	if _, err := w.Write([]byte{0xE0 | uint8(len(d))}); err != nil {
		return err
	}
	for k, e := range d {
		if err := encodeOpackString(w, k); err != nil {
			return err
		}
		switch t := e.(type) {
		case string:
			if err := encodeOpackString(w, t); err != nil {
				return err
			}
		case []byte:
			if err := encodeOpackData(w, t); err != nil {
				return err
			}
		default:
			return fmt.Errorf("opack: unsupported value type %T", e)
		}
	}
	return nil
}

func encodeOpackString(w io.Writer, s string) error {
	if err := writeOpackLength(w, 0x40, len(s)); err != nil {
		return err
	}
	_, err := w.Write([]byte(s))
	return err
}

func encodeOpackData(w io.Writer, b []byte) error {
	if err := writeOpackLength(w, 0x70, len(b)); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}

func writeOpackLength(w io.Writer, t byte, l int) error {
	var id []byte
	switch {
	case l <= 0xF:
		id = []byte{t | byte(l)}
	case l < 0x20:
		id = []byte{(t + (1 << 4)) | (byte(l) & 0xF)}
	case l <= 0xFF:
		id = []byte{(t + (2 << 4)) | 0x1, byte(l)}
	default:
		return fmt.Errorf("opack: value too long: %d", l)
	}
	_, err := w.Write(id)
	return err
}
