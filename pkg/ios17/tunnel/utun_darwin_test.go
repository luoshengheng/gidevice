//go:build darwin

package tunnel

import (
	"os"
	"strings"
	"testing"
)

func TestPrivilegesMentionRemotedWhenNotRoot(t *testing.T) {
	err := checkTunnelPrivileges()
	if os.Geteuid() == 0 {
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	if err == nil {
		t.Fatal("expected a privilege error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "sudo") || !strings.Contains(msg, "remoted") {
		t.Fatalf("privilege error should explain sudo and remoted: %s", msg)
	}
}
