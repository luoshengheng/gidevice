package ios17

import (
	"fmt"
	"strconv"
	"strings"
)

type tunnelMode int

const (
	tunnelModeUserspace tunnelMode = iota
	tunnelModeRemotePair
)

// tunnelModeForVersion picks the tunnel transport for a ProductVersion string
// such as "17.3.1" or "18.0".
//
//   - 17.0.0 inclusive through 17.4.0 exclusive: remote pairing (QUIC + utun)
//   - 17.4.0 and newer: lockdown CoreDeviceProxy userspace TUN
func tunnelModeForVersion(productVersion string) (tunnelMode, error) {
	maj, min, patch, err := parseProductVersion(productVersion)
	if err != nil {
		return 0, err
	}
	if versionLess(maj, min, patch, 17, 0, 0) {
		return 0, fmt.Errorf("ios17: product version %s is older than iOS 17", strings.TrimSpace(productVersion))
	}
	if versionLess(maj, min, patch, 17, 4, 0) {
		return tunnelModeRemotePair, nil
	}
	return tunnelModeUserspace, nil
}

func parseProductVersion(s string) (maj, min, patch int, err error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, 0, 0, fmt.Errorf("ios17: product version is empty")
	}
	parts := strings.Split(s, ".")
	nums := [3]int{}
	n := len(parts)
	if n > 3 {
		n = 3
	}
	for i := 0; i < n; i++ {
		if parts[i] == "" {
			return 0, 0, 0, fmt.Errorf("ios17: invalid product version %q", s)
		}
		v, convErr := strconv.Atoi(parts[i])
		if convErr != nil || v < 0 {
			return 0, 0, 0, fmt.Errorf("ios17: invalid product version %q", s)
		}
		nums[i] = v
	}
	return nums[0], nums[1], nums[2], nil
}

func versionLess(aMaj, aMin, aPatch, bMaj, bMin, bPatch int) bool {
	if aMaj != bMaj {
		return aMaj < bMaj
	}
	if aMin != bMin {
		return aMin < bMin
	}
	return aPatch < bPatch
}
