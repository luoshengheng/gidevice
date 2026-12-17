package tunnel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

type tunnelParameters struct {
	ServerAddress     string `json:"serverAddress"`
	ServerRSDPort     uint64 `json:"serverRSDPort"`
	ClientParameters  struct {
		Address string `json:"address"`
		Mask    string `json:"mask"`
		Mtu     uint64 `json:"mtu"`
	} `json:"clientParameters"`
}

func exchangeCoreTunnelParameters(stream io.ReadWriteCloser) (tunnelParameters, error) {
	rq, err := json.Marshal(map[string]interface{}{
		"type": "clientHandshakeRequest",
		"mtu":  1280,
	})
	if err != nil {
		return tunnelParameters{}, err
	}

	buf := bytes.NewBuffer(nil)
	_, _ = buf.Write([]byte("CDTunnel\000"))
	_ = buf.WriteByte(byte(len(rq)))
	_, _ = buf.Write(rq)

	if _, err = stream.Write(buf.Bytes()); err != nil {
		return tunnelParameters{}, err
	}

	header := make([]byte, len("CDTunnel")+2)
	if _, err := io.ReadFull(stream, header); err != nil {
		return tunnelParameters{}, fmt.Errorf("could not read header from stream: %w", err)
	}
	bodyLen := header[len(header)-1]
	res := make([]byte, bodyLen)
	if _, err := io.ReadFull(stream, res); err != nil {
		return tunnelParameters{}, fmt.Errorf("could not read body from stream: %w", err)
	}

	var parameters tunnelParameters
	if err := json.Unmarshal(res, &parameters); err != nil {
		return tunnelParameters{}, err
	}
	return parameters, nil
}
