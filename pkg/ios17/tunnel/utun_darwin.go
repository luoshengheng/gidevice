//go:build darwin

package tunnel

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/songgao/water"
)

func checkTunnelPrivileges() error {
	if os.Geteuid() == 0 {
		return nil
	}
	return fmt.Errorf("iOS 17.0-17.3 remote pairing needs root to create a utun interface (euid=%d). Re-run with sudo. On macOS, also stop remoted so it releases the device interface: `sudo pkill -SIGSTOP remoted` (resume later with `sudo pkill -SIGCONT remoted`)", os.Geteuid())
}

// setupTunnelInterface creates a utun device and assigns the tunnel IPv6 address.
// MTU 1202 matches the QUIC datagram path used by the device.
func setupTunnelInterface(tunnelInfo tunnelParameters) (io.ReadWriteCloser, error) {
	ifce, err := water.New(water.Config{DeviceType: water.TUN})
	if err != nil {
		return nil, fmt.Errorf("create utun: %w. This needs root (`sudo`)", err)
	}
	const prefixLength = 64
	const mtu = 1202
	addr := fmt.Sprintf("%s/%d", tunnelInfo.ClientParameters.Address, prefixLength)
	if err := runCmd(exec.Command("/sbin/ifconfig", ifce.Name(), "inet6", "add", addr)); err != nil {
		_ = ifce.Close()
		return nil, fmt.Errorf("assign %s on %s: %w", addr, ifce.Name(), err)
	}
	if err := runCmd(exec.Command("/sbin/ifconfig", ifce.Name(), "mtu", fmt.Sprintf("%d", mtu), "up")); err != nil {
		_ = ifce.Close()
		return nil, fmt.Errorf("configure %s: %w", ifce.Name(), err)
	}
	logf("utun %s up %s mtu %d", ifce.Name(), addr, mtu)
	return ifce, nil
}

func runCmd(cmd *exec.Cmd) error {
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return fmt.Errorf("%s: %w", cmd.String(), err)
		}
		return fmt.Errorf("%s: %s: %w", cmd.String(), msg, err)
	}
	return nil
}
