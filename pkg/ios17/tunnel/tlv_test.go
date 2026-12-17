package tunnel

import (
	"bytes"
	"testing"
)

func TestTLVCoalesceFragments(t *testing.T) {
	payload := bytes.Repeat([]byte{0xab}, 300)
	buf := newTlvBuffer()
	buf.writeByte(typeState, pairStateStartRequest)
	buf.writeData(typePublicKey, payload)
	buf.writeData(typeSalt, []byte{1, 2, 3, 4})

	gotKey, err := tlvReader(buf.bytes()).readCoalesced(typePublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotKey, payload) {
		t.Fatalf("public key len=%d, want %d", len(gotKey), len(payload))
	}
	gotSalt, err := tlvReader(buf.bytes()).readCoalesced(typeSalt)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotSalt, []byte{1, 2, 3, 4}) {
		t.Fatalf("salt = %v", gotSalt)
	}
	state, err := tlvReader(buf.bytes()).readCoalesced(typeState)
	if err != nil {
		t.Fatal(err)
	}
	if len(state) != 1 || state[0] != pairStateStartRequest {
		t.Fatalf("state = %v", state)
	}
}
