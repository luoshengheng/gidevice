package ios17

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

const tunnelDialTimeout = 15 * time.Second

// ErrDialTimeout marks a tunnel/RSD TCP connect that timed out.
var ErrDialTimeout = errors.New("dial timed out")

func dialTunnelTCP(address string) (*net.TCPConn, error) {
	d := net.Dialer{Timeout: tunnelDialTimeout}
	conn, err := d.Dial("tcp", address)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, fmt.Errorf("%w after %v: %w", ErrDialTimeout, tunnelDialTimeout, err)
		}
		return nil, err
	}
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("dialTunnelTCP: expected *net.TCPConn")
	}
	_ = tcp.SetKeepAlive(true)
	_ = tcp.SetKeepAlivePeriod(time.Second)
	return tcp, nil
}

// ConnectTUN dials a service on the device tunnel interface.
// For userspace TUN, it dials the local forwarder and writes the remote IPv6 + port preamble.
func ConnectTUN(remoteIP string, port int, userspace bool, userspaceHost string, userspacePort int) (*net.TCPConn, error) {
	if port <= 0 {
		return nil, fmt.Errorf("ConnectTUN: invalid port %d — service missing from RSD (is DDI mounted?)", port)
	}
	if !userspace {
		return dialTunnelTCP(fmt.Sprintf("[%s]:%d", remoteIP, port))
	}
	if userspaceHost == "" {
		userspaceHost = "127.0.0.1"
	}
	conn, err := dialTunnelTCP(fmt.Sprintf("%s:%d", userspaceHost, userspacePort))
	if err != nil {
		return nil, fmt.Errorf("ConnectTUN userspace: %w", err)
	}
	ip := net.ParseIP(remoteIP)
	if ip == nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ConnectTUN: invalid remote IP %q", remoteIP)
	}
	if _, err = conn.Write(ip.To16()); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ConnectTUN userspace write ip: %w", err)
	}
	portBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(portBytes, uint32(port))
	if _, err = conn.Write(portBytes); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ConnectTUN userspace write port: %w", err)
	}
	return conn, nil
}
