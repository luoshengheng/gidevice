package tunnel

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const deviceRSDPort = 58783

// manualPairTimeout bounds a new pairing, which waits for the Trust button.
const manualPairTimeout = 3 * time.Minute

// ManualPairAndConnectToTunnel discovers the device ethernet interface, pairs
// over RemoteXPC, and brings up a QUIC tunnel on a kernel utun interface.
// This is the iOS 17.0-17.3 path. On macOS the process must be root, and
// remoted must not be holding the device interface (`sudo pkill -SIGSTOP remoted`).
func ManualPairAndConnectToTunnel(ctx context.Context, udid string, records PairRecordManager) (Tunnel, error) {
	if err := checkTunnelPrivileges(); err != nil {
		return Tunnel{}, fmt.Errorf("remote pairing: %w", err)
	}
	if udid == "" {
		return Tunnel{}, fmt.Errorf("remote pairing: udid is empty")
	}
	if records.selfId.Identifier == "" {
		return Tunnel{}, fmt.Errorf("remote pairing: pair records have no host identity")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	addr, err := FindDeviceInterfaceAddress(ctx, udid)
	if err != nil {
		return Tunnel{}, fmt.Errorf("remote pairing: %w", err)
	}
	logf("device %s ethernet address %s", udid, addr)

	port, err := untrustedServicePort(ctx, addr, udid)
	if err != nil {
		return Tunnel{}, fmt.Errorf("remote pairing: %w", err)
	}
	logf("untrusted tunnel service on [%s]:%d", addr, port)

	raw, err := dialDevice(ctx, addr, port, 15*time.Second)
	if err != nil {
		return Tunnel{}, fmt.Errorf("remote pairing: connect untrusted tunnel service [%s]:%d: %w", addr, port, err)
	}
	_ = raw.SetKeepAlive(true)
	_ = raw.SetKeepAlivePeriod(time.Second)

	h, err := newHTTP(raw)
	if err != nil {
		_ = raw.Close()
		return Tunnel{}, fmt.Errorf("remote pairing: http2 to untrusted tunnel service: %w", err)
	}
	xpcConn, err := newXPCConnection(h)
	if err != nil {
		_ = h.Close()
		return Tunnel{}, fmt.Errorf("remote pairing: RemoteXPC to untrusted tunnel service: %w", err)
	}
	ts := newTunnelServiceWithXpc(xpcConn, h, records)

	// Pair-verify is immediate. A new pairing waits until the user taps Trust.
	pairCtx, pairCancel := context.WithTimeout(ctx, manualPairTimeout)
	defer pairCancel()
	errCh := make(chan error, 1)
	go func() { errCh <- ts.ManualPair() }()
	select {
	case <-pairCtx.Done():
		_ = ts.Close()
		<-errCh
		if errors.Is(pairCtx.Err(), context.DeadlineExceeded) {
			return Tunnel{}, fmt.Errorf("remote pairing: timed out waiting to pair. Unlock the device and tap Trust if prompted: %w", pairCtx.Err())
		}
		return Tunnel{}, fmt.Errorf("remote pairing: %w", pairCtx.Err())
	case err = <-errCh:
		if err != nil {
			_ = ts.Close()
			return Tunnel{}, fmt.Errorf("remote pairing: %w", err)
		}
	}

	listener, err := ts.createTunnelListener()
	if err != nil {
		_ = ts.Close()
		return Tunnel{}, fmt.Errorf("remote pairing: create QUIC listener: %w", err)
	}
	tun, err := connectToTunnel(ctx, listener, addr, udid)
	if err != nil {
		_ = ts.Close()
		return Tunnel{}, err
	}
	prev := tun.closer
	var once sync.Once
	var closeErr error
	tun.closer = func() error {
		once.Do(func() {
			var pairErr error
			if prev != nil {
				pairErr = prev()
			}
			closeErr = errors.Join(pairErr, ts.Close())
		})
		return closeErr
	}
	return tun, nil
}

func untrustedServicePort(ctx context.Context, addr, udid string) (int, error) {
	got, services, err := rsdHandshake(ctx, addr, deviceRSDPort, 15*time.Second)
	if err != nil {
		return 0, fmt.Errorf("RSD handshake on [%s]:%d failed: %w", addr, deviceRSDPort, err)
	}
	if got != udid {
		return 0, fmt.Errorf("RSD on [%s]:%d reported udid %s, want %s", addr, deviceRSDPort, got, udid)
	}
	port := services[untrustedTunnelServiceName]
	if port == 0 {
		return 0, fmt.Errorf("RSD on [%s]:%d has no %s (device must be unlocked and on iOS 17.0-17.3)", addr, deviceRSDPort, untrustedTunnelServiceName)
	}
	return port, nil
}

func connectToTunnel(ctx context.Context, info tunnelListener, addr, udid string) (Tunnel, error) {
	logf("QUIC tunnel endpoint [%s]:%d udid=%s", addr, info.TunnelPort, udid)
	tlsConf, err := createTlsConfig(info)
	if err != nil {
		return Tunnel{}, fmt.Errorf("remote pairing: tls config: %w", err)
	}
	qconn, udp, err := dialQUIC(ctx, addr, info.TunnelPort, tlsConf)
	if err != nil {
		return Tunnel{}, fmt.Errorf("remote pairing: %w", err)
	}
	closeQUIC := func() error {
		return errors.Join(qconn.CloseWithError(0, ""), udp.Close())
	}
	if err = qconn.SendDatagram(make([]byte, 1024)); err != nil {
		_ = closeQUIC()
		return Tunnel{}, fmt.Errorf("remote pairing: initial QUIC datagram: %w", err)
	}
	stream, err := qconn.OpenStream()
	if err != nil {
		_ = closeQUIC()
		return Tunnel{}, fmt.Errorf("remote pairing: open QUIC stream: %w", err)
	}
	tunnelInfo, err := exchangeCoreTunnelParameters(stream)
	_ = stream.Close()
	if err != nil {
		_ = closeQUIC()
		return Tunnel{}, fmt.Errorf("remote pairing: exchange tunnel parameters: %w", err)
	}
	if tunnelInfo.ServerAddress == "" || tunnelInfo.ServerRSDPort == 0 || tunnelInfo.ClientParameters.Address == "" {
		_ = closeQUIC()
		return Tunnel{}, fmt.Errorf("remote pairing: incomplete tunnel parameters address=%q rsdPort=%d client=%q", tunnelInfo.ServerAddress, tunnelInfo.ServerRSDPort, tunnelInfo.ClientParameters.Address)
	}

	utun, err := setupTunnelInterface(tunnelInfo)
	if err != nil {
		_ = closeQUIC()
		return Tunnel{}, fmt.Errorf("remote pairing: %w", err)
	}

	// Detach from the setup deadline so the data plane stays up until Close.
	tunnelCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	go func() {
		if err := forwardDataToInterface(tunnelCtx, qconn, utun); err != nil && tunnelCtx.Err() == nil {
			logf("forward device to utun stopped udid=%s: %v", udid, err)
		}
	}()
	mtu := tunnelInfo.ClientParameters.Mtu
	if mtu == 0 {
		mtu = 2048
	}
	go func() {
		if err := forwardDataToDevice(tunnelCtx, mtu, utun, qconn); err != nil && tunnelCtx.Err() == nil {
			logf("forward utun to device stopped udid=%s: %v", udid, err)
		}
	}()

	var once sync.Once
	var closeErr error
	return Tunnel{
		Address: tunnelInfo.ServerAddress,
		RsdPort: int(tunnelInfo.ServerRSDPort),
		Udid:    udid,
		closer: func() error {
			once.Do(func() {
				cancel()
				closeErr = errors.Join(closeQUIC(), utun.Close())
			})
			return closeErr
		},
	}, nil
}

// dialQUIC opens an IPv6 (or IPv4) UDP socket and dials the tunnel endpoint.
// quic.DialAddr listens on 0.0.0.0, which cannot reach the device's IPv6
// link-local address.
func dialQUIC(ctx context.Context, addr string, port uint64, tlsConf *tls.Config) (*quic.Conn, *net.UDPConn, error) {
	remote := fmt.Sprintf("[%s]:%d", addr, port)
	udpAddr, err := net.ResolveUDPAddr("udp", remote)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve QUIC endpoint %s: %w", remote, err)
	}
	network := "udp4"
	local := &net.UDPAddr{IP: net.IPv4zero}
	if udpAddr.IP.To4() == nil {
		network = "udp6"
		local = &net.UDPAddr{IP: net.IPv6unspecified}
	}
	udpConn, err := net.ListenUDP(network, local)
	if err != nil {
		return nil, nil, fmt.Errorf("listen %s for QUIC: %w", network, err)
	}
	dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	conn, err := quic.Dial(dialCtx, udpConn, udpAddr, tlsConf, &quic.Config{
		EnableDatagrams: true,
		KeepAlivePeriod: time.Second,
	})
	if err != nil {
		_ = udpConn.Close()
		return nil, nil, fmt.Errorf("QUIC dial %s: %w", remote, err)
	}
	return conn, udpConn, nil
}

func createTlsConfig(info tunnelListener) (*tls.Config, error) {
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		SignatureAlgorithm:    x509.SHA256WithRSA,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &info.PrivateKey.PublicKey, info.PrivateKey)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(info.PrivateKey)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{cert},
		ClientAuth:         tls.NoClientCert,
		NextProtos:         []string{"RemotePairingTunnelProtocol"},
		CurvePreferences:   []tls.CurveID{tls.CurveP256},
	}, nil
}

func forwardDataToDevice(ctx context.Context, mtu uint64, r io.Reader, conn *quic.Conn) error {
	if mtu == 0 || mtu > 65535 {
		mtu = 2048
	}
	packet := make([]byte, mtu)
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
			n, err := r.Read(packet)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("read utun: %w", err)
			}
			if n <= 0 {
				continue
			}
			if err = conn.SendDatagram(packet[:n]); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("send datagram: %w", err)
			}
		}
	}
}

func forwardDataToInterface(ctx context.Context, conn *quic.Conn, w io.Writer) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
			b, err := conn.ReceiveDatagram(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("receive datagram: %w", err)
			}
			if _, err = w.Write(b); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("write utun: %w", err)
			}
		}
	}
}
