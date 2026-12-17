package tunnel

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestPairRecordManagerRoundTrip(t *testing.T) {
	dir := t.TempDir()
	first, err := NewPairRecordManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	if first.selfId.Identifier == "" {
		t.Fatal("empty identifier")
	}
	second, err := NewPairRecordManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	if first.selfId.Identifier != second.selfId.Identifier {
		t.Fatalf("identifier changed: %s vs %s", first.selfId.Identifier, second.selfId.Identifier)
	}
	if !bytes.Equal(first.selfId.PublicKey, second.selfId.PublicKey) {
		t.Fatal("public key changed")
	}
	if !first.selfId.privateKey().Equal(second.selfId.privateKey()) {
		t.Fatal("private key changed")
	}
	if _, err := os.Stat(filepath.Join(dir, "peers")); err != nil {
		t.Fatal(err)
	}
	if err := first.StoreDeviceInfo(peerInfo{Identifier: "PEER", Name: "phone", PublicKey: []byte{1, 2}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "peers", "PEER.plist")); err != nil {
		t.Fatal(err)
	}
}
