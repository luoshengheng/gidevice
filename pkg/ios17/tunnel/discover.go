package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/grandcat/zeroconf"
)

const discoverTimeout = 25 * time.Second

// FindDeviceInterfaceAddress browses _remoted._tcp on each IPv6 interface and
// returns the link-local address (ip%iface) whose RSD handshake matches udid.
func FindDeviceInterfaceAddress(ctx context.Context, udid string) (string, error) {
	if udid == "" {
		return "", fmt.Errorf("discover device interface: udid is empty")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// Always use a child context so a successful return stops mDNS, and cap
	// the browse so a missing device cannot block forever.
	ctx, cancel := context.WithTimeout(ctx, discoverTimeout)
	defer cancel()

	ifaces, err := net.Interfaces()
	if err != nil {
		return "", fmt.Errorf("discover device interface: list interfaces: %w", err)
	}

	result := make(chan string, 1)
	started := 0
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		resolver, err := zeroconf.NewResolver(zeroconf.SelectIfaces([]net.Interface{iface}), zeroconf.SelectIPTraffic(zeroconf.IPv6))
		if err != nil {
			logf("mDNS resolver on %s: %v", iface.Name, err)
			continue
		}
		entries := make(chan *zeroconf.ServiceEntry, 16)
		if err := resolver.Browse(ctx, "_remoted._tcp", "local.", entries); err != nil {
			logf("mDNS browse on %s: %v", iface.Name, err)
			continue
		}
		started++
		go consumeRemotedEntries(ctx, udid, iface.Name, entries, result)
	}
	if started == 0 {
		return "", fmt.Errorf("discover device interface: no network interfaces could browse _remoted._tcp")
	}

	select {
	case addr := <-result:
		logf("found %s at %s", udid, addr)
		return addr, nil
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", fmt.Errorf("timed out browsing _remoted._tcp for %s. Unlock the device and keep it connected. On macOS, remoted often holds the device network interface; stop it with `sudo pkill -SIGSTOP remoted` (resume later with `sudo pkill -SIGCONT remoted`): %w", udid, ctx.Err())
		}
		return "", fmt.Errorf("discover _remoted._tcp for %s: %w", udid, ctx.Err())
	}
}

func consumeRemotedEntries(ctx context.Context, udid, iface string, entries <-chan *zeroconf.ServiceEntry, result chan<- string) {
	for {
		select {
		case <-ctx.Done():
			// Keep reading briefly so zeroconf can finish a blocking send and
			// observe cancellation (it does not select on ctx while sending).
			timer := time.NewTimer(2 * time.Second)
			defer timer.Stop()
			for {
				select {
				case <-entries:
				case <-timer.C:
					return
				}
			}
		case entry := <-entries:
			if entry == nil {
				continue
			}
			for _, ip6 := range entry.AddrIPv6 {
				if len(ip6) == 0 {
					continue
				}
				ip := append(net.IP(nil), ip6...)
				port := entry.Port
				go tryRemotedHandshake(ctx, ip, port, iface, udid, result)
			}
		}
	}
}

func tryRemotedHandshake(ctx context.Context, ip net.IP, port int, iface, udid string, result chan<- string) {
	if port <= 0 {
		return
	}
	addr := ip.String() + "%" + iface
	probe, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	got, _, err := rsdHandshake(probe, addr, port, 4*time.Second)
	if err != nil {
		logf("RSD probe [%s]:%d: %v", addr, port, err)
		return
	}
	if got != udid {
		return
	}
	select {
	case result <- addr:
	case <-ctx.Done():
	}
}
