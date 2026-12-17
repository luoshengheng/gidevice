package tunnel

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/electricbubble/gidevice/pkg/ios17/http"
	"github.com/electricbubble/gidevice/pkg/ios17/xpc"
)

func dialDevice(ctx context.Context, addr string, port int, timeout time.Duration) (*net.TCPConn, error) {
	if port <= 0 {
		return nil, fmt.Errorf("invalid port %d", port)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", fmt.Sprintf("[%s]:%d", addr, port))
	if err != nil {
		return nil, err
	}
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("expected *net.TCPConn")
	}
	return tcp, nil
}

func newHTTP(conn io.ReadWriteCloser) (*http.HttpConnection, error) {
	return http.NewHttpConnection(conn)
}

func newXPCConnection(h *http.HttpConnection) (*xpc.Connection, error) {
	clientServer, err := h.OpenStream()
	if err != nil {
		return nil, err
	}
	serverClient, err := h.OpenStream()
	if err != nil {
		return nil, err
	}
	if err = initializeXPC(clientServer, serverClient); err != nil {
		return nil, err
	}
	return xpc.New(clientServer, serverClient, func() (io.ReadWriteCloser, error) {
		return h.OpenStream()
	}, h)
}

func initializeXPC(csWriter, ssWriter io.ReadWriter) error {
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

// rsdHandshake reads the device's Remote Service Discovery map. It does not
// send a host handshake; that announcement belongs to the tunnel RSD session.
func rsdHandshake(ctx context.Context, addr string, port int, timeout time.Duration) (string, map[string]int, error) {
	conn, err := dialDevice(ctx, addr, port, timeout)
	if err != nil {
		return "", nil, err
	}
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	h, err := newHTTP(conn)
	if err != nil {
		_ = conn.Close()
		return "", nil, err
	}
	defer h.Close()
	x, err := newXPCConnection(h)
	if err != nil {
		return "", nil, err
	}
	return readRSDServices(x)
}

func readRSDServices(x *xpc.Connection) (string, map[string]int, error) {
	m, err := x.ReceiveOnClientServerStream()
	if err != nil {
		return "", nil, fmt.Errorf("read RSD handshake: %w", err)
	}
	udid := ""
	if properties, ok := m["Properties"].(map[string]interface{}); ok {
		if u, ok := properties["UniqueDeviceID"].(string); ok {
			udid = u
		}
	}
	if udid == "" {
		return "", nil, fmt.Errorf("RSD handshake missing UniqueDeviceID")
	}
	if m["MessageType"] != "Handshake" {
		return "", nil, fmt.Errorf("RSD handshake unexpected MessageType %v", m["MessageType"])
	}
	servicesMap, ok := m["Services"].(map[string]interface{})
	if !ok {
		return "", nil, fmt.Errorf("RSD handshake missing Services")
	}
	services := make(map[string]int, len(servicesMap))
	for name, entry := range servicesMap {
		em, ok := entry.(map[string]interface{})
		if !ok {
			continue
		}
		portString, _ := em["Port"].(string)
		p, err := strconv.ParseInt(portString, 10, 32)
		if err != nil {
			return "", nil, fmt.Errorf("RSD port for %s: %w", name, err)
		}
		services[name] = int(p)
	}
	return udid, services, nil
}
