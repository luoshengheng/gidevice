package ios17

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/electricbubble/gidevice/pkg/ios17/tunnel"
	"github.com/electricbubble/gidevice/pkg/libimobiledevice"
)

const (
	coreDeviceProxyService = "com.apple.internal.devicecompute.CoreDeviceProxy"
	// 0 = ask the OS for a free localhost port (avoids clash with leftover tunnels).
	defaultUserspacePort = 0
)

// ConnProvider opens a named lockdown service and returns a raw connection.
// Implemented by gidevice device (CoreDeviceProxy / ImageMounter etc.).
type ConnProvider func(serviceName string) (libimobiledevice.InnerConn, error)

// Session holds an RSD tunnel and the service map from the device.
// iOS 17.4+ uses an embedded userspace TUN. iOS 17.0-17.3 uses a kernel utun
// brought up by remote pairing.
type Session struct {
	Tunnel   tunnel.Tunnel
	Services HandshakeResponse

	mu sync.Mutex
}

// Prepare starts an RSD tunnel for udid and returns a Session.
// productVersion selects the transport: 17.4 and newer use lockdown
// CoreDeviceProxy (openService); 17.0 through 17.3 use remote pairing over the
// device network interface and ignore openService.
// Personalized DDI must already be mounted for developer services such as Instruments.
func Prepare(ctx context.Context, udid string, productVersion string, openService ConnProvider) (*Session, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	mode, err := tunnelModeForVersion(productVersion)
	if err != nil {
		return nil, err
	}
	switch mode {
	case tunnelModeUserspace:
		return prepareUserspace(ctx, udid, openService)
	case tunnelModeRemotePair:
		return prepareRemotePair(ctx, udid)
	default:
		return nil, fmt.Errorf("ios17: unsupported tunnel mode for %s", productVersion)
	}
}

func prepareUserspace(ctx context.Context, udid string, openService ConnProvider) (*Session, error) {
	if openService == nil {
		return nil, fmt.Errorf("ios17: CoreDeviceProxy ConnProvider is nil")
	}
	inner, err := openService(coreDeviceProxyService)
	if err != nil {
		return nil, fmt.Errorf("ios17: open CoreDeviceProxy: %w (need Developer Mode + Personalized DDI; iOS 17.4+)", err)
	}
	raw := inner.RawConn()
	if raw == nil {
		inner.Close()
		return nil, fmt.Errorf("ios17: CoreDeviceProxy connection has no RawConn")
	}
	// Own the connection for the tunnel lifetime; do not close InnerConn wrapper separately.
	tun, err := tunnel.ConnectUserspaceLockdown(ctx, &rawCloser{Conn: raw, onClose: func() { inner.Close() }}, udid, defaultUserspacePort)
	if err != nil {
		inner.Close()
		return nil, fmt.Errorf("ios17: start userspace tunnel: %w", err)
	}

	info := TunnelInfo{
		Address:          tun.Address,
		RsdPort:          tun.RsdPort,
		Udid:             udid,
		UserspaceTUN:     true,
		UserspaceTUNPort: tun.UserspaceTUNPort,
	}
	hs, err := HandshakeRSD(info)
	if err != nil {
		_ = tun.Close()
		return nil, fmt.Errorf("ios17: RSD handshake: %w", err)
	}
	return &Session{Tunnel: tun, Services: hs}, nil
}

func prepareRemotePair(ctx context.Context, udid string) (*Session, error) {
	dir, err := remotePairingDir()
	if err != nil {
		return nil, err
	}
	records, err := tunnel.NewPairRecordManager(dir)
	if err != nil {
		return nil, fmt.Errorf("ios17: remote pairing records in %s: %w", dir, err)
	}
	tun, err := tunnel.ManualPairAndConnectToTunnel(ctx, udid, records)
	if err != nil {
		return nil, fmt.Errorf("ios17: iOS 17.0-17.3 remote pairing tunnel: %w", err)
	}
	// The utun route can take a moment before the device RSD port accepts a dial.
	var hs HandshakeResponse
	var hsErr error
	for attempt := 1; attempt <= 5; attempt++ {
		hs, hsErr = HandshakeRSD(TunnelInfo{
			Address: tun.Address,
			RsdPort: tun.RsdPort,
			Udid:    udid,
		})
		if hsErr == nil {
			return &Session{Tunnel: tun, Services: hs}, nil
		}
		if attempt == 5 {
			break
		}
		select {
		case <-ctx.Done():
			_ = tun.Close()
			return nil, fmt.Errorf("ios17: RSD handshake over remote pairing tunnel: %w", ctx.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
	_ = tun.Close()
	return nil, fmt.Errorf("ios17: RSD handshake over remote pairing tunnel: %w", hsErr)
}

// remotePairingDir is ~/.gidevice/remotepairing for the process home.
// Under sudo that is usually /var/root unless HOME is preserved.
func remotePairingDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("ios17: home directory for remote pairing records: %w", err)
	}
	dir := filepath.Join(home, ".gidevice", "remotepairing")
	if err := os.MkdirAll(filepath.Join(dir, "peers"), 0o755); err != nil {
		return "", fmt.Errorf("ios17: create %s: %w", dir, err)
	}
	return dir, nil
}

// Close tears down the tunnel.
func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.Tunnel.Close()
}

// ConnectService dials a named RSD service through the tunnel.
// Userspace tunnels connect to the local forwarder; kernel utun tunnels dial the device address directly.
func (s *Session) ConnectService(service string) (libimobiledevice.InnerConn, error) {
	port := s.Services.GetPort(service)
	if port == 0 {
		return nil, fmt.Errorf("ios17: service %q not in RSD (is Personalized DDI mounted?)", service)
	}
	conn, err := ConnectTUN(s.Tunnel.Address, port, s.Tunnel.UserspaceTUN, s.Tunnel.UserspaceTUNHost, s.Tunnel.UserspaceTUNPort)
	if err != nil {
		return nil, err
	}
	return newTCPInnerConn(conn), nil
}

// ConnectInstruments dials com.apple.instruments.dtservicehub.
func (s *Session) ConnectInstruments() (libimobiledevice.InnerConn, error) {
	return s.ConnectService(InstrumentsRSDService)
}

type rawCloser struct {
	net.Conn
	onClose func()
	once    sync.Once
}

func (r *rawCloser) Close() error {
	var err error
	r.once.Do(func() {
		err = r.Conn.Close()
		if r.onClose != nil {
			r.onClose()
		}
	})
	return err
}

func newTCPInnerConn(conn *net.TCPConn) libimobiledevice.InnerConn {
	return &tcpInnerConn{conn: conn, timeout: 30 * time.Second}
}

type tcpInnerConn struct {
	conn    *net.TCPConn
	timeout time.Duration
}

func (c *tcpInnerConn) Write(data []byte) error {
	if c.timeout > 0 {
		_ = c.conn.SetWriteDeadline(time.Now().Add(c.timeout))
	}
	_, err := c.conn.Write(data)
	return err
}

func (c *tcpInnerConn) Read(length int) ([]byte, error) {
	if c.timeout > 0 {
		_ = c.conn.SetReadDeadline(time.Now().Add(c.timeout))
	}
	data := make([]byte, 0, length)
	for len(data) < length {
		buf := make([]byte, length-len(data))
		n, err := c.conn.Read(buf)
		if n > 0 {
			data = append(data, buf[:n]...)
		}
		if err != nil {
			if len(data) == length {
				return data, nil
			}
			if n == 0 {
				return nil, err
			}
		}
	}
	return data, nil
}

func (c *tcpInnerConn) Handshake(_ []int, _ *libimobiledevice.PairRecord) error { return nil }
func (c *tcpInnerConn) DismissSSL() error                                       { return nil }
func (c *tcpInnerConn) Close()                                                  { _ = c.conn.Close() }
func (c *tcpInnerConn) RawConn() net.Conn                                       { return c.conn }
func (c *tcpInnerConn) Timeout(d time.Duration)                                 { c.timeout = d }
