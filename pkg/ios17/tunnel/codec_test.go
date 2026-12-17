package tunnel

import (
	"bytes"
	"io"
	"testing"
)

type fakeXPC struct {
	sent []map[string]interface{}
	recv []map[string]interface{}
	err  error
}

func (f *fakeXPC) Send(data map[string]interface{}, _ ...uint32) error {
	if f.err != nil {
		return f.err
	}
	f.sent = append(f.sent, data)
	return nil
}

func (f *fakeXPC) ReceiveOnClientServerStream() (map[string]interface{}, error) {
	if len(f.recv) == 0 {
		return nil, io.EOF
	}
	m := f.recv[0]
	f.recv = f.recv[1:]
	return m, nil
}

func TestControlChannelEventRoundTrip(t *testing.T) {
	f := &fakeXPC{}
	rw := newControlChannelReadWriter(f)
	pd := &pairingData{
		data:            []byte{1, 2, 3, 4},
		kind:            "verifyManualPairing",
		sendingHost:     "host",
		startNewSession: true,
	}
	if err := rw.writeEvent(pd); err != nil {
		t.Fatal(err)
	}
	if len(f.sent) != 1 {
		t.Fatalf("sent %d messages", len(f.sent))
	}
	value := f.sent[0]["value"].(map[string]interface{})
	if value["sequenceNumber"] != uint64(1) {
		t.Fatalf("sequence = %v", value["sequenceNumber"])
	}
	if value["originatedBy"] != "host" {
		t.Fatalf("originatedBy = %v", value["originatedBy"])
	}

	f.recv = []map[string]interface{}{f.sent[0]}
	var got pairingData
	if err := rw.readEvent(&got); err != nil {
		t.Fatal(err)
	}
	if got.kind != pd.kind || got.sendingHost != pd.sendingHost || !got.startNewSession || !bytes.Equal(got.data, pd.data) {
		t.Fatalf("got %+v", got)
	}
}
