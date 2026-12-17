package ios17

import (
	"fmt"
	"io"
	"net"
	"strconv"

	"github.com/electricbubble/gidevice/pkg/ios17/http"
	"github.com/electricbubble/gidevice/pkg/ios17/xpc"
	"github.com/google/uuid"
)

// InstrumentsRSDService is the Instruments / DTX hub exposed over RSD on iOS 17+.
const InstrumentsRSDService = "com.apple.instruments.dtservicehub"

// ServiceEntry is one RSD-published service.
type ServiceEntry struct {
	Port uint32
}

// HandshakeResponse holds the device UDID and RSD service map.
type HandshakeResponse struct {
	Udid     string
	Services map[string]ServiceEntry
}

// GetPort returns the TCP port for a service name, or 0 if missing.
func (r HandshakeResponse) GetPort(service string) int {
	if s, ok := r.Services[service]; ok {
		return int(s.Port)
	}
	return 0
}

type rsdService struct {
	xpc *xpc.Connection
	c   io.Closer
}

func (s rsdService) Close() error {
	return s.c.Close()
}

func newRsdService(conn *net.TCPConn) (rsdService, error) {
	h, err := http.NewHttpConnection(conn)
	if err != nil {
		return rsdService{}, fmt.Errorf("newRsdService: http2: %w", err)
	}
	x, err := createXpcConnection(h)
	if err != nil {
		_ = h.Close()
		return rsdService{}, fmt.Errorf("newRsdService: xpc: %w", err)
	}
	return rsdService{xpc: x, c: h}, nil
}

func createXpcConnection(h *http.HttpConnection) (*xpc.Connection, error) {
	clientServer, err := h.OpenStream()
	if err != nil {
		return nil, err
	}
	serverClient, err := h.OpenStream()
	if err != nil {
		return nil, err
	}
	if err = initializeXpcConnection(clientServer, serverClient); err != nil {
		return nil, err
	}
	return xpc.New(clientServer, serverClient, func() (io.ReadWriteCloser, error) {
		return h.OpenStream()
	}, h)
}

func initializeXpcConnection(csWriter, ssWriter io.ReadWriter) error {
	if err := xpc.EncodeMessage(csWriter, xpc.Message{Flags: xpc.AlwaysSetFlag, Body: map[string]interface{}{}, Id: 0}); err != nil {
		return err
	}
	if _, err := xpc.DecodeMessage(csWriter); err != nil {
		return err
	}
	if err := xpc.EncodeMessage(ssWriter, xpc.Message{Flags: xpc.InitHandshakeFlag | xpc.AlwaysSetFlag, Body: nil, Id: 0}); err != nil {
		return err
	}
	if _, err := xpc.DecodeMessage(ssWriter); err != nil {
		return err
	}
	if err := xpc.EncodeMessage(csWriter, xpc.Message{Flags: 0x201, Body: nil, Id: 0}); err != nil {
		return err
	}
	if _, err := xpc.DecodeMessage(csWriter); err != nil {
		return err
	}
	return nil
}

func (s rsdService) handshake() (HandshakeResponse, error) {
	m, err := s.xpc.ReceiveOnClientServerStream()
	if err != nil {
		return HandshakeResponse{}, fmt.Errorf("handshake receive: %w", err)
	}
	udid := ""
	if properties, ok := m["Properties"].(map[string]interface{}); ok {
		if u, ok := properties["UniqueDeviceID"].(string); ok {
			udid = u
		}
	}
	if udid == "" {
		return HandshakeResponse{}, fmt.Errorf("handshake: missing UniqueDeviceID")
	}
	if m["MessageType"] != "Handshake" {
		return HandshakeResponse{}, fmt.Errorf("handshake: unexpected MessageType %v", m["MessageType"])
	}
	servicesMap, ok := m["Services"].(map[string]interface{})
	if !ok {
		return HandshakeResponse{}, fmt.Errorf("handshake: missing Services")
	}
	res := make(map[string]ServiceEntry, len(servicesMap))
	for name, entry := range servicesMap {
		em, ok := entry.(map[string]interface{})
		if !ok {
			continue
		}
		portString, _ := em["Port"].(string)
		p, err := strconv.ParseInt(portString, 10, 32)
		if err != nil {
			return HandshakeResponse{}, fmt.Errorf("handshake: parse port for %s: %w", name, err)
		}
		res[name] = ServiceEntry{Port: uint32(p)}
	}
	// Announce host capabilities (large XPC payloads).
	_ = s.sendHostHandshake(m)
	return HandshakeResponse{Udid: udid, Services: res}, nil
}

func (s rsdService) sendHostHandshake(deviceHandshake map[string]interface{}) error {
	properties := map[string]interface{}{
		"BootSessionUUID": uuid.New(),
	}
	if p, ok := deviceHandshake["Properties"].(map[string]interface{}); ok {
		if flags, ok := p["RemoteXPCVersionFlags"]; ok {
			properties["RemoteXPCVersionFlags"] = flags
		}
	}
	msg := map[string]interface{}{
		"MessageType":              "Handshake",
		"MessagingProtocolVersion": deviceHandshake["MessagingProtocolVersion"],
		"Properties":               properties,
		"Services":                 map[string]interface{}{},
		"UUID":                     uuid.New(),
	}
	return s.xpc.Send(msg)
}

// HandshakeRSD connects to the device RSD endpoint and returns the service map.
func HandshakeRSD(info TunnelInfo) (HandshakeResponse, error) {
	host := "127.0.0.1"
	conn, err := ConnectTUN(info.Address, info.RsdPort, info.UserspaceTUN, host, info.UserspaceTUNPort) //nolint:staticcheck // host fixed for embedded userspace
	if err != nil {
		return HandshakeResponse{}, fmt.Errorf("HandshakeRSD: dial: %w", err)
	}
	svc, err := newRsdService(conn)
	if err != nil {
		_ = conn.Close()
		return HandshakeResponse{}, err
	}
	defer svc.Close()
	return svc.handshake()
}
