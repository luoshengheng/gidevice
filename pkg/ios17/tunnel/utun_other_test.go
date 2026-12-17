//go:build !darwin

package tunnel

import (
	"strings"
	"testing"
)

func TestPrivilegesRequireDarwin(t *testing.T) {
	err := checkTunnelPrivileges()
	if err == nil || !strings.Contains(err.Error(), "darwin") {
		t.Fatalf("expected a darwin-only error, got %v", err)
	}
}
