package ios17

import (
	"encoding/binary"
	"fmt"

	"howett.net/plist"

	"github.com/electricbubble/gidevice/pkg/libimobiledevice"
)

const amfiLockdownService = "com.apple.amfi.lockdown"

// RevealDeveloperMode asks AMFI to expose the Developer Mode toggle in
// Settings → Privacy & Security. Required when the device has a passcode
// (full enable via action 1 is then blocked by iOS).
func RevealDeveloperMode(openService func(service string) (libimobiledevice.InnerConn, error)) error {
	if openService == nil {
		return fmt.Errorf("RevealDeveloperMode: openService is required")
	}
	conn, err := openService(amfiLockdownService)
	if err != nil {
		return fmt.Errorf("RevealDeveloperMode: start %s: %w", amfiLockdownService, err)
	}
	defer conn.Close()

	body, err := plist.Marshal(map[string]interface{}{"action": 0}, plist.XMLFormat)
	if err != nil {
		return fmt.Errorf("RevealDeveloperMode: encode: %w", err)
	}
	buf := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(body)))
	copy(buf[4:], body)
	if err = conn.Write(buf); err != nil {
		return fmt.Errorf("RevealDeveloperMode: send: %w", err)
	}

	hdr, err := conn.Read(4)
	if err != nil {
		return fmt.Errorf("RevealDeveloperMode: read header: %w", err)
	}
	n := binary.BigEndian.Uint32(hdr)
	if n == 0 || n > 1<<20 {
		return fmt.Errorf("RevealDeveloperMode: invalid response length %d", n)
	}
	payload, err := conn.Read(int(n))
	if err != nil {
		return fmt.Errorf("RevealDeveloperMode: read body: %w", err)
	}
	var resp map[string]interface{}
	if _, err = plist.Unmarshal(payload, &resp); err != nil {
		return fmt.Errorf("RevealDeveloperMode: parse: %w", err)
	}
	if errMsg, ok := resp["Error"]; ok {
		return fmt.Errorf("RevealDeveloperMode: %v", errMsg)
	}
	if _, ok := resp["success"]; ok {
		return nil
	}
	return fmt.Errorf("RevealDeveloperMode: unexpected response: %+v", resp)
}
