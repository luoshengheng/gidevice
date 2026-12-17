package ios17

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/electricbubble/gidevice/pkg/libimobiledevice"
)

func TestParseTSSResponse(t *testing.T) {
	r, err := parseTSSResponse(strings.NewReader("STATUS=0&MESSAGE=SUCCESS&REQUEST_STRING=<plist/>"))
	if err != nil {
		t.Fatal(err)
	}
	if r.status != 0 || r.message != "SUCCESS" || r.requestString != "<plist/>" {
		t.Fatalf("unexpected response: %+v", r)
	}
	if _, err = parseTSSResponse(strings.NewReader("REQUEST_STRING=abc&STATUS=0")); err == nil {
		t.Fatal("expected REQUEST_STRING-not-last error")
	}
}

func TestApplyRestoreRequestRules(t *testing.T) {
	rules := []restoreRequestRule{
		{Actions: map[string]interface{}{"EPRO": true}, Conditions: map[string]interface{}{"ApCurrentProductionMode": true, "ApRequiresImage4": true}},
		{Actions: map[string]interface{}{"ESEC": true}, Conditions: map[string]interface{}{"ApRawSecurityMode": true, "ApRequiresImage4": true}},
		{Actions: map[string]interface{}{"EPRO": false}, Conditions: map[string]interface{}{"ApInRomDFU": true}},
		{Actions: map[string]interface{}{"ESEC": false}, Conditions: map[string]interface{}{"SomeUnknownCondition": true}},
		{Actions: map[string]interface{}{"EPRO": uint64(255)}, Conditions: map[string]interface{}{"ApCurrentProductionMode": true, "ApRequiresImage4": true}},
	}
	params := map[string]interface{}{
		"ApProductionMode": true,
		"ApSecurityMode":   true,
		"ApSupportsImg4":   true,
	}
	entry := map[string]interface{}{"Trusted": true}
	applyRestoreRequestRules(entry, params, rules)
	if entry["EPRO"] != true || entry["ESEC"] != true {
		t.Fatalf("production device flags: %#v", entry)
	}
}

func TestPlistFramingRoundTrip(t *testing.T) {
	conn := &bufConn{}
	m := &personalizedMounter{conn: conn}
	want := map[string]interface{}{
		"Command":        "ReceiveBytes",
		"ImageType":      "Personalized",
		"ImageSignature": []byte{1, 2, 3, 4},
	}
	if err := m.writePlist(want); err != nil {
		t.Fatal(err)
	}
	raw := conn.buf.Bytes()
	if len(raw) < 4 || raw[0] != 0 || raw[1] != 0 {
		t.Fatalf("expected 4-byte big-endian length prefix, got %x", raw[:4])
	}
	got, err := m.readPlist()
	if err != nil {
		t.Fatal(err)
	}
	if got["Command"] != "ReceiveBytes" || got["ImageType"] != "Personalized" {
		t.Fatalf("round trip: %#v", got)
	}
	sig, ok := got["ImageSignature"].([]byte)
	if !ok || !bytes.Equal(sig, []byte{1, 2, 3, 4}) {
		t.Fatalf("signature: %#v", got["ImageSignature"])
	}
}

func TestFindPersonalizedDDI(t *testing.T) {
	root := t.TempDir()
	restore := filepath.Join(root, personalizedDDIName, "Restore")
	if err := os.MkdirAll(restore, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restore, buildManifestFile), []byte("bplist00"), 0o644); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "other", "Restore")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, buildManifestFile), []byte("bplist00"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, ok := findPersonalizedDDI(root)
	if !ok || got != restore {
		t.Fatalf("findPersonalizedDDI = %q, %v; want %q", got, ok, restore)
	}
	direct, ok := findPersonalizedDDI(restore)
	if !ok || direct != restore {
		t.Fatalf("direct Restore dir = %q, %v", direct, ok)
	}
}

func TestFindIdentity(t *testing.T) {
	manifest := buildManifest{BuildIdentities: []buildIdentity{
		{BoardID: "0x10", ChipID: "0x8120"},
		{BoardID: "0x02", ChipID: "0x8030"},
	}}
	id, err := manifest.findIdentity(personalizationIdentifiers{BoardId: 0x02, ChipID: 0x8030})
	if err != nil {
		t.Fatal(err)
	}
	if id.ApBoardID() != 0x02 || id.ApChipID() != 0x8030 {
		t.Fatalf("identity %+v", id)
	}
	if _, err = manifest.findIdentity(personalizationIdentifiers{BoardId: 1, ChipID: 2}); err == nil {
		t.Fatal("expected missing identity error")
	}
}

type bufConn struct {
	buf bytes.Buffer
}

func (c *bufConn) Write(data []byte) error {
	_, err := c.buf.Write(data)
	return err
}

func (c *bufConn) Read(length int) ([]byte, error) {
	if c.buf.Len() < length {
		return nil, os.ErrDeadlineExceeded
	}
	b := make([]byte, length)
	_, err := c.buf.Read(b)
	return b, err
}

func (c *bufConn) Handshake([]int, *libimobiledevice.PairRecord) error { return nil }
func (c *bufConn) DismissSSL() error                                   { return nil }
func (c *bufConn) Close()                                              {}
func (c *bufConn) RawConn() net.Conn                                   { return nil }
func (c *bufConn) Timeout(time.Duration)                               {}
