//go:build !darwin

package tunnel

import (
	"fmt"
	"io"
)

func checkTunnelPrivileges() error {
	return fmt.Errorf("iOS 17.0-17.3 remote pairing uses a kernel utun interface and is only implemented on darwin")
}

func setupTunnelInterface(tunnelInfo tunnelParameters) (io.ReadWriteCloser, error) {
	return nil, checkTunnelPrivileges()
}
