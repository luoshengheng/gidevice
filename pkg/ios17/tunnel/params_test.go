package tunnel

import (
	"bytes"
	"testing"
)

type packetRW struct {
	r *bytes.Reader
	w bytes.Buffer
}

func (p *packetRW) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *packetRW) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *packetRW) Close() error                { return nil }

func TestExchangeCoreTunnelParameters(t *testing.T) {
	body := []byte(`{"serverAddress":"fd00::1","serverRSDPort":59999,"clientParameters":{"address":"fd00::2","mtu":1280}}`)
	frame := append([]byte("CDTunnel\x00"), byte(len(body)))
	frame = append(frame, body...)
	rw := &packetRW{r: bytes.NewReader(frame)}
	got, err := exchangeCoreTunnelParameters(rw)
	if err != nil {
		t.Fatal(err)
	}
	if got.ServerAddress != "fd00::1" || got.ServerRSDPort != 59999 || got.ClientParameters.Address != "fd00::2" || got.ClientParameters.Mtu != 1280 {
		t.Fatalf("%+v", got)
	}
	if !bytes.HasPrefix(rw.w.Bytes(), []byte("CDTunnel\x00")) {
		t.Fatalf("request = %q", rw.w.Bytes())
	}
}
