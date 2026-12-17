package ios17

import "testing"

func TestTunnelModeForVersion(t *testing.T) {
	cases := []struct {
		version string
		mode    tunnelMode
		wantErr bool
	}{
		{version: "17", mode: tunnelModeRemotePair},
		{version: "17.0", mode: tunnelModeRemotePair},
		{version: "17.0.0", mode: tunnelModeRemotePair},
		{version: "17.3.1", mode: tunnelModeRemotePair},
		{version: " 17.3 ", mode: tunnelModeRemotePair},
		{version: "17.4", mode: tunnelModeUserspace},
		{version: "17.4.0", mode: tunnelModeUserspace},
		{version: "17.4.1", mode: tunnelModeUserspace},
		{version: "18.0", mode: tunnelModeUserspace},
		{version: "18.2.1", mode: tunnelModeUserspace},
		{version: "16.7.1", wantErr: true},
		{version: "", wantErr: true},
		{version: "nope", wantErr: true},
		{version: "17.4.beta", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.version, func(t *testing.T) {
			mode, err := tunnelModeForVersion(tc.version)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("tunnelModeForVersion(%q) = %d, want error", tc.version, mode)
				}
				return
			}
			if err != nil {
				t.Fatalf("tunnelModeForVersion(%q): %v", tc.version, err)
			}
			if mode != tc.mode {
				t.Fatalf("tunnelModeForVersion(%q) = %d, want %d", tc.version, mode, tc.mode)
			}
		})
	}
}
