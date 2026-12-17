package ios17

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"howett.net/plist"
)

const tssURL = "https://gs.apple.com/TSS/controller?action=2"

type tssClient struct {
	h *http.Client
}

func newTssClient() tssClient {
	return tssClient{
		h: &http.Client{
			Timeout:   time.Minute,
			Transport: http.DefaultTransport,
		},
	}
}

func (t tssClient) getSignature(identity buildIdentity, identifiers personalizationIdentifiers, nonce []byte, ecid uint64) ([]byte, error) {
	params := map[string]interface{}{
		"@ApImg4Ticket":     true,
		"@BBTicket":         true,
		"@HostPlatformInfo": "mac",
		"@VersionInfo":      "libauthinstall-1104.0.9",
		"@UUID":             uuid.New().String(),
		"ApBoardID":         identifiers.BoardId,
		"ApChipID":          identifiers.ChipID,
		"ApECID":            ecid,
		"ApNonce":           nonce,
		"ApProductionMode":  true,
		"ApSecurityDomain":  identifiers.SecurityDomain,
		"ApSecurityMode":    true,
		"SepNonce":          make([]byte, 20),
		"UID_MODE":          false,
	}

	// Developer disk images are personalized for a production, secure, img4 device.
	tssParameters := map[string]interface{}{
		"ApProductionMode": true,
		"ApSecurityMode":   true,
		"ApSupportsImg4":   true,
	}
	rules := identity.restoreRequestRules()

	for key, entry := range identity.Manifest {
		if !entry.Trusted {
			continue
		}
		entryParams := map[string]interface{}{
			"Digest":  entry.Digest,
			"Trusted": true,
		}
		if entry.EPRO != nil {
			entryParams["EPRO"] = *entry.EPRO
		}
		if entry.ESEC != nil {
			entryParams["ESEC"] = *entry.ESEC
		}
		applyRestoreRequestRules(entryParams, tssParameters, rules)

		if key == "PersonalizedDMG" || key == "PersonalizedDmg" {
			if entry.Name != "" {
				entryParams["Name"] = entry.Name
			} else {
				entryParams["Name"] = "DeveloperDiskImage"
			}
		}
		params[key] = entryParams
	}

	for k, v := range identifiers.AdditionalIdentifiers {
		params[k] = v
	}

	return t.requestTicket(params, "ApImg4Ticket")
}

func (t tssClient) requestTicket(params map[string]interface{}, ticketKey string) ([]byte, error) {
	buf := bytes.NewBuffer(nil)
	if err := plist.NewEncoderForFormat(buf, plist.XMLFormat).Encode(params); err != nil {
		return nil, fmt.Errorf("requestTicket: failed to encode request body: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, tssURL, buf)
	if err != nil {
		return nil, err
	}
	res, err := t.h.Do(req)
	if err != nil {
		return nil, fmt.Errorf("requestTicket: failed to send request: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("requestTicket: unexpected response status %d", res.StatusCode)
	}
	resp, err := parseTSSResponse(res.Body)
	if err != nil {
		return nil, fmt.Errorf("requestTicket: failed to parse response: %w", err)
	}
	if resp.status != 0 {
		return nil, fmt.Errorf("unexpected status in response %d: %q", resp.status, resp.message)
	}
	var ticket map[string]interface{}
	if _, err = plist.Unmarshal([]byte(resp.requestString), &ticket); err != nil {
		return nil, fmt.Errorf("requestTicket: failed to decode plist data: %w", err)
	}
	if raw, ok := ticket[ticketKey].([]byte); ok {
		return raw, nil
	}
	return nil, fmt.Errorf("requestTicket: could not get '%s' value from response", ticketKey)
}

type tssResponse struct {
	status        int
	message       string
	requestString string
}

func parseTSSResponse(r io.Reader) (tssResponse, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return tssResponse{}, fmt.Errorf("parseTSSResponse: could not read content: %w", err)
	}
	s := string(b)
	end := func(s string) int {
		if idx := strings.Index(s, "&"); idx >= 0 {
			return idx
		}
		return len(s)
	}

	var res tssResponse
	statusIdx := strings.Index(s, "STATUS=")
	if statusIdx >= 0 {
		status := s[statusIdx+len("STATUS="):]
		status = status[:end(status)]
		stat, err := strconv.ParseInt(status, 10, 64)
		if err != nil {
			return tssResponse{}, fmt.Errorf("parseTSSResponse: could not parse status %q: %w", status, err)
		}
		res.status = int(stat)
	}
	messageIdx := strings.Index(s, "MESSAGE=")
	if messageIdx >= 0 {
		message := s[messageIdx+len("MESSAGE="):]
		res.message = message[:end(message)]
	}
	requestStringIdx := strings.Index(s, "REQUEST_STRING=")
	if requestStringIdx >= 0 {
		if requestStringIdx <= messageIdx || requestStringIdx <= statusIdx {
			return tssResponse{}, fmt.Errorf("REQUEST_STRING value must come last")
		}
		requestString := s[requestStringIdx+len("REQUEST_STRING="):]
		res.requestString = requestString[:end(requestString)]
	}
	return res, nil
}
