package tunnel

import (
	"crypto/cipher"
	"encoding/binary"
	"encoding/json"
	"fmt"
)

type eventCodec interface {
	Encode() map[string]interface{}
	Decode(e map[string]interface{}) error
}

type pairingData struct {
	data            []byte
	kind            string
	sendingHost     string
	startNewSession bool
}

func (p *pairingData) Encode() map[string]interface{} {
	return map[string]interface{}{
		"pairingData": map[string]interface{}{
			"_0": map[string]interface{}{
				"data":            p.data,
				"kind":            p.kind,
				"sendingHost":     p.sendingHost,
				"startNewSession": p.startNewSession,
			},
		},
	}
}

func (p *pairingData) Decode(e map[string]interface{}) error {
	pd, err := getChildMap(e, "pairingData", "_0")
	if err != nil {
		return err
	}
	if data, ok := pd["data"].([]byte); ok {
		p.data = data
	}
	if kind, ok := pd["kind"].(string); ok {
		p.kind = kind
	}
	if startNewSession, ok := pd["startNewSession"].(bool); ok {
		p.startNewSession = startNewSession
	}
	if sendingHost, ok := pd["sendingHost"].(string); ok {
		p.sendingHost = sendingHost
	}
	return nil
}

type pairVerifyFailed struct{}

func (p pairVerifyFailed) Encode() map[string]interface{} {
	return map[string]interface{}{
		"pairVerifyFailed": map[string]interface{}{},
	}
}

func (p pairVerifyFailed) Decode(_ map[string]interface{}) error {
	return nil
}

func getChildMap(m map[string]interface{}, keys ...string) (map[string]interface{}, error) {
	if len(keys) == 0 {
		return m, nil
	}
	k := keys[0]
	child, ok := m[k].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("getChildMap: missing %q", k)
	}
	return getChildMap(child, keys[1:]...)
}

type xpcConn interface {
	Send(data map[string]interface{}, flags ...uint32) error
	ReceiveOnClientServerStream() (map[string]interface{}, error)
}

// controlChannelReadWriter wraps messages in RemotePairing.ControlChannelMessageEnvelope.
type controlChannelReadWriter struct {
	seqNr uint64
	conn  xpcConn
}

func newControlChannelReadWriter(conn xpcConn) *controlChannelReadWriter {
	return &controlChannelReadWriter{seqNr: 1, conn: conn}
}

func (c *controlChannelReadWriter) writeEvent(e eventCodec) error {
	return c.write(map[string]interface{}{
		"plain": map[string]interface{}{
			"_0": map[string]interface{}{
				"event": map[string]interface{}{
					"_0": e.Encode(),
				},
			},
		},
	})
}

func (c *controlChannelReadWriter) readEvent(e eventCodec) error {
	m, err := c.read()
	if err != nil {
		return fmt.Errorf("readEvent: %w", err)
	}
	event, err := getChildMap(m, "plain", "_0", "event", "_0")
	if err != nil {
		return fmt.Errorf("readEvent: %w", err)
	}
	return e.Decode(event)
}

func (c *controlChannelReadWriter) writeRequest(req map[string]interface{}) error {
	return c.write(map[string]interface{}{
		"plain": map[string]interface{}{
			"_0": map[string]interface{}{
				"request": map[string]interface{}{
					"_0": req,
				},
			},
		},
	})
}

func (c *controlChannelReadWriter) write(message map[string]interface{}) error {
	envelope := map[string]interface{}{
		"mangledTypeName": "RemotePairing.ControlChannelMessageEnvelope",
		"value": map[string]interface{}{
			"message":        message,
			"originatedBy":   "host",
			"sequenceNumber": c.seqNr,
		},
	}
	c.seqNr++
	if err := c.conn.Send(envelope); err != nil {
		return fmt.Errorf("control channel send: %w", err)
	}
	return nil
}

func (c *controlChannelReadWriter) read() (map[string]interface{}, error) {
	p, err := c.conn.ReceiveOnClientServerStream()
	if err != nil {
		return nil, err
	}
	value, err := getChildMap(p, "value")
	if err != nil {
		return nil, err
	}
	return getChildMap(value, "message")
}

// cipherStream is the AEAD channel inside the control envelope.
// A host message and the following device message share one nonce; the counter
// advances when the host sends the next message.
type cipherStream struct {
	controlChannel *controlChannelReadWriter
	clientCipher   cipher.AEAD
	serverCipher   cipher.AEAD
	nonce          []byte
	sequence       uint64
}

func newCipherStream(controlChannel *controlChannelReadWriter, clientCipher, serverCipher cipher.AEAD) *cipherStream {
	return &cipherStream{
		controlChannel: controlChannel,
		clientCipher:   clientCipher,
		serverCipher:   serverCipher,
		nonce:          make([]byte, clientCipher.NonceSize()),
	}
}

func (c *cipherStream) write(p map[string]interface{}) error {
	c.updateNonce()
	marshalled, err := json.Marshal(p)
	if err != nil {
		return err
	}
	encrypted := c.clientCipher.Seal(nil, c.nonce, marshalled, nil)
	c.sequence++
	return c.controlChannel.write(map[string]interface{}{
		"streamEncrypted": map[string]interface{}{
			"_0": encrypted,
		},
	})
}

func (c *cipherStream) read(p *map[string]interface{}) error {
	m, err := c.controlChannel.read()
	if err != nil {
		return err
	}
	streamEncr, err := getChildMap(m, "streamEncrypted")
	if err != nil {
		return fmt.Errorf("cipherStream: expected streamEncrypted payload: %w", err)
	}
	cip, ok := streamEncr["_0"].([]byte)
	if !ok {
		return fmt.Errorf("cipherStream: encrypted payload is %T", streamEncr["_0"])
	}
	plain, err := c.serverCipher.Open(nil, c.nonce, cip, nil)
	if err != nil {
		return fmt.Errorf("cipherStream: decrypt: %w", err)
	}
	if err := json.Unmarshal(plain, p); err != nil {
		return fmt.Errorf("cipherStream: json: %w", err)
	}
	return nil
}

func (c *cipherStream) updateNonce() {
	b := binary.LittleEndian.AppendUint64(nil, c.sequence)
	copy(c.nonce[:8], b)
}
