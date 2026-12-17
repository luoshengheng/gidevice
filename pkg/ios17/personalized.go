package ios17

import (
	"archive/zip"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/electricbubble/gidevice/pkg/libimobiledevice"
	"howett.net/plist"
)

const (
	imageMounterService = "com.apple.mobile.mobile_image_mounter"
	personalizedDDIName = "ddi-17E5179g"
	personalizedDDIURL  = "https://deviceboxhq.com/ddi-17E5179g.zip"
	buildManifestFile   = "BuildManifest.plist"

	// maxPlistPayload matches the lockdown service packet cap used for
	// length-prefixed plists (trust caches and tickets stay well under this).
	maxPlistPayload = 1 << 24
)

// MountPersonalized mounts an iOS 17+ personalized Developer Disk Image.
// restoreDir is the Restore directory that contains BuildManifest.plist.
// An empty restoreDir downloads the universal image into ~/.gidevice/ddi.
// openService opens a lockdown service (com.apple.mobile.mobile_image_mounter).
// getValue reads a lockdown value; UniqueChipID is used as the ECID.
func MountPersonalized(restoreDir string, openService func(service string) (libimobiledevice.InnerConn, error), getValue func(domain, key string) (interface{}, error)) error {
	if openService == nil || getValue == nil {
		return fmt.Errorf("MountPersonalized: openService and getValue are required")
	}
	dir, err := resolveRestoreDir(restoreDir)
	if err != nil {
		return fmt.Errorf("MountPersonalized: %w", err)
	}
	ecidVal, err := getValue("", "UniqueChipID")
	if err != nil {
		return fmt.Errorf("MountPersonalized: could not read UniqueChipID: %w", err)
	}
	ecid, ok := plistUint(ecidVal)
	if !ok {
		return fmt.Errorf("MountPersonalized: UniqueChipID has unexpected type %T", ecidVal)
	}

	conn, err := openService(imageMounterService)
	if err != nil {
		return fmt.Errorf("MountPersonalized: open %s: %w", imageMounterService, err)
	}
	m := &personalizedMounter{conn: conn, ecid: ecid, open: openService, tss: newTssClient()}
	defer m.close()
	return m.mount(dir)
}

type personalizedImageInfo struct {
	identifiers personalizationIdentifiers
	identity    buildIdentity
	dmgPath     string
}

type personalizedMounter struct {
	conn libimobiledevice.InnerConn
	ecid uint64
	open func(service string) (libimobiledevice.InnerConn, error)
	tss  tssClient
}

func (m *personalizedMounter) close() {
	if m.conn != nil {
		m.conn.Close()
		m.conn = nil
	}
}

func (m *personalizedMounter) mount(imagePath string) error {
	image, err := m.findDmgFile(imagePath)
	if err != nil {
		return fmt.Errorf("MountPersonalized: %w", err)
	}

	digest, err := sha384File(image.dmgPath)
	if err != nil {
		return fmt.Errorf("MountPersonalized: %w", err)
	}
	signature, err := m.queryPersonalizationManifest(digest)
	if err != nil {
		log.Printf("[gidevice/ios17] no existing device-side manifest, requesting TSS signature: %v", err)
		if err = m.reconnect(); err != nil {
			return fmt.Errorf("MountPersonalized: reconnect after manifest query: %w", err)
		}
		nonce, err := m.queryNonce()
		if err != nil {
			return fmt.Errorf("MountPersonalized: %w", err)
		}
		signature, err = m.tss.getSignature(image.identity, image.identifiers, nonce, m.ecid)
		if err != nil {
			return fmt.Errorf("MountPersonalized: TSS signature: %w", err)
		}
	}

	info, err := os.Stat(image.dmgPath)
	if err != nil {
		return fmt.Errorf("MountPersonalized: stat dmg: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("MountPersonalized: expected a dmg file, got a directory: %s", image.dmgPath)
	}

	// A large personalized DMG can take longer than a short service deadline.
	m.conn.Timeout(15 * time.Minute)
	if err = m.sendReceiveBytes(signature, uint64(info.Size())); err != nil {
		return fmt.Errorf("MountPersonalized: %w", err)
	}
	if err = writeFile(m.conn, image.dmgPath); err != nil {
		return fmt.Errorf("MountPersonalized: upload dmg: %w", err)
	}
	if err = m.readStatus("ReceiveBytes", "Complete"); err != nil {
		return fmt.Errorf("MountPersonalized: %w", err)
	}

	trustPath := image.identity.trustCachePath()
	if trustPath == "" {
		return fmt.Errorf("MountPersonalized: manifest identity has no LoadableTrustCache path")
	}
	trustCache, err := os.ReadFile(filepath.Join(imagePath, trustPath))
	if err != nil {
		return fmt.Errorf("MountPersonalized: could not load trust cache: %w", err)
	}
	if err = m.mountPersonalizedImage(signature, trustCache); err != nil {
		return fmt.Errorf("MountPersonalized: %w", err)
	}
	if err = m.writePlist(map[string]interface{}{"Command": "Hangup"}); err != nil {
		return fmt.Errorf("MountPersonalized: Hangup: %w", err)
	}
	return nil
}

func (m *personalizedMounter) reconnect() error {
	m.close()
	conn, err := m.open(imageMounterService)
	if err != nil {
		return err
	}
	m.conn = conn
	return nil
}

func (m *personalizedMounter) findDmgFile(imagePath string) (personalizedImageInfo, error) {
	manifest, err := loadBuildManifest(filepath.Join(imagePath, buildManifestFile))
	if err != nil {
		return personalizedImageInfo{}, err
	}
	identifiers, err := m.queryIdentifiers()
	if err != nil {
		return personalizedImageInfo{}, err
	}
	identity, err := manifest.findIdentity(identifiers)
	if err != nil {
		return personalizedImageInfo{}, fmt.Errorf("could not find identity for identifiers %+v: %w", identifiers, err)
	}
	dmg := identity.dmgPath()
	if dmg == "" {
		return personalizedImageInfo{}, fmt.Errorf("manifest identity has no PersonalizedDMG path")
	}
	return personalizedImageInfo{
		identifiers: identifiers,
		identity:    identity,
		dmgPath:     filepath.Join(imagePath, dmg),
	}, nil
}

func (m *personalizedMounter) queryIdentifiers() (personalizationIdentifiers, error) {
	err := m.writePlist(map[string]interface{}{
		"Command":               "QueryPersonalizationIdentifiers",
		"PersonalizedImageType": "DeveloperDiskImage",
	})
	if err != nil {
		return personalizationIdentifiers{}, fmt.Errorf("QueryPersonalizationIdentifiers: %w", err)
	}
	resp, err := m.readPlist()
	if err != nil {
		return personalizationIdentifiers{}, fmt.Errorf("QueryPersonalizationIdentifiers: %w", err)
	}
	raw, ok := resp["PersonalizationIdentifiers"].(map[string]interface{})
	if !ok {
		return personalizationIdentifiers{}, fmt.Errorf("QueryPersonalizationIdentifiers: no PersonalizationIdentifiers in %+v", resp)
	}
	ids := personalizationIdentifiers{AdditionalIdentifiers: map[string]interface{}{}}
	for k, v := range raw {
		if strings.HasPrefix(k, "Ap,") {
			ids.AdditionalIdentifiers[k] = v
		}
	}
	if n, ok := plistUint(raw["BoardId"]); ok {
		ids.BoardId = int(n)
	}
	if n, ok := plistUint(raw["ChipID"]); ok {
		ids.ChipID = int(n)
	}
	if n, ok := plistUint(raw["SecurityDomain"]); ok {
		ids.SecurityDomain = int(n)
	}
	return ids, nil
}

func (m *personalizedMounter) queryPersonalizationManifest(digest []byte) ([]byte, error) {
	err := m.writePlist(map[string]interface{}{
		"Command":               "QueryPersonalizationManifest",
		"PersonalizedImageType": "DeveloperDiskImage",
		"ImageType":             "DeveloperDiskImage",
		"ImageSignature":        digest,
	})
	if err != nil {
		return nil, fmt.Errorf("QueryPersonalizationManifest: %w", err)
	}
	resp, err := m.readPlist()
	if err != nil {
		return nil, fmt.Errorf("QueryPersonalizationManifest: %w", err)
	}
	if sig, ok := resp["ImageSignature"].([]byte); ok && len(sig) > 0 {
		return sig, nil
	}
	return nil, fmt.Errorf("QueryPersonalizationManifest: no ImageSignature in response")
}

func (m *personalizedMounter) queryNonce() ([]byte, error) {
	err := m.writePlist(map[string]interface{}{
		"Command":               "QueryNonce",
		"HostProcessName":       "CoreDeviceService",
		"PersonalizedImageType": "DeveloperDiskImage",
	})
	if err != nil {
		return nil, fmt.Errorf("QueryNonce: %w", err)
	}
	resp, err := m.readPlist()
	if err != nil {
		return nil, fmt.Errorf("QueryNonce: %w", err)
	}
	if nonce, ok := resp["PersonalizationNonce"].([]byte); ok && len(nonce) > 0 {
		return nonce, nil
	}
	return nil, fmt.Errorf("QueryNonce: no PersonalizationNonce in response")
}

func (m *personalizedMounter) sendReceiveBytes(signature []byte, imageSize uint64) error {
	err := m.writePlist(map[string]interface{}{
		"Command":        "ReceiveBytes",
		"ImageSignature": signature,
		"ImageSize":      imageSize,
		"ImageType":      "Personalized",
	})
	if err != nil {
		return fmt.Errorf("ReceiveBytes: %w", err)
	}
	return m.readStatus("ReceiveBytes", "ReceiveBytesAck")
}

func (m *personalizedMounter) mountPersonalizedImage(signature, trustCache []byte) error {
	err := m.writePlist(map[string]interface{}{
		"Command":         "MountImage",
		"ImageSignature":  signature,
		"ImageType":       "Personalized",
		"ImageTrustCache": trustCache,
	})
	if err != nil {
		return fmt.Errorf("MountImage: %w", err)
	}
	return m.readStatus("MountImage", "Complete")
}

func (m *personalizedMounter) readStatus(command, expected string) error {
	resp, err := m.readPlist()
	if err != nil {
		return fmt.Errorf("%s: failed to read response: %w", command, err)
	}
	if deviceError, ok := resp["Error"]; ok {
		msg := fmt.Sprintf("%s: device responded with error: %v", command, deviceError)
		if detail, ok := resp["DetailedError"]; ok {
			msg += fmt.Sprintf(": %v", detail)
		}
		return fmt.Errorf("%s", msg)
	}
	if status, ok := resp["Status"]; !ok || status != expected {
		return fmt.Errorf("%s: unexpected response: %+v", command, resp)
	}
	return nil
}

// writePlist sends a 4-byte big-endian length-prefixed XML plist, the same
// framing as gidevice service packets.
func (m *personalizedMounter) writePlist(v interface{}) error {
	body, err := plist.Marshal(v, plist.XMLFormat)
	if err != nil {
		return err
	}
	buf := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(body)))
	copy(buf[4:], body)
	return m.conn.Write(buf)
}

// readPlist reads a 4-byte big-endian length-prefixed XML or binary plist.
func (m *personalizedMounter) readPlist() (map[string]interface{}, error) {
	hdr, err := m.conn.Read(4)
	if err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr)
	if n > maxPlistPayload {
		return nil, fmt.Errorf("plist payload length %d exceeds maximum %d", n, maxPlistPayload)
	}
	body, err := m.conn.Read(int(n))
	if err != nil {
		return nil, err
	}
	var resp map[string]interface{}
	if _, err = plist.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func writeFile(conn libimobiledevice.InnerConn, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	buf := make([]byte, 1<<20)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			if werr := conn.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func sha384File(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("sha384: open %s: %w", path, err)
	}
	defer f.Close()
	h := sha512.New384()
	if _, err = io.Copy(h, f); err != nil {
		return nil, fmt.Errorf("sha384: hash %s: %w", path, err)
	}
	return h.Sum(nil), nil
}

func resolveRestoreDir(restoreDir string) (string, error) {
	if restoreDir != "" {
		dir, ok := findPersonalizedDDI(restoreDir)
		if !ok {
			return "", fmt.Errorf("no Restore directory with %s under %s", buildManifestFile, restoreDir)
		}
		return dir, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	base := filepath.Join(home, ".gidevice", "ddi")
	if err = os.MkdirAll(base, 0o755); err != nil {
		return "", err
	}
	if dir, ok := findPersonalizedDDI(base); ok {
		log.Printf("[gidevice/ios17] using personalized DDI at %s", dir)
		return dir, nil
	}

	zipPath := filepath.Join(base, personalizedDDIName+".zip")
	extracted := filepath.Join(base, personalizedDDIName)
	if _, err = os.Stat(zipPath); err != nil {
		log.Printf("[gidevice/ios17] downloading %s", personalizedDDIURL)
		if err = downloadFile(zipPath, personalizedDDIURL); err != nil {
			return "", err
		}
	} else {
		log.Printf("[gidevice/ios17] using cached archive %s", zipPath)
	}
	if err = unzip(zipPath, extracted); err != nil {
		_ = os.RemoveAll(extracted)
		_ = os.Remove(zipPath)
		log.Printf("[gidevice/ios17] extracting %s failed (%v), downloading again", zipPath, err)
		if err = downloadFile(zipPath, personalizedDDIURL); err != nil {
			return "", err
		}
		if err = unzip(zipPath, extracted); err != nil {
			return "", fmt.Errorf("extract %s: %w", zipPath, err)
		}
	}
	if dir, ok := findPersonalizedDDI(extracted); ok {
		return dir, nil
	}
	if dir, ok := findPersonalizedDDI(base); ok {
		return dir, nil
	}
	return "", fmt.Errorf("extracted %s but did not find Restore/%s", zipPath, buildManifestFile)
}

// findPersonalizedDDI returns a Restore directory that contains BuildManifest.plist.
// If p itself is that directory, it is returned. Otherwise the walk prefers a
// directory named exactly after the pinned DDI.
func findPersonalizedDDI(base string) (string, bool) {
	info, err := os.Stat(base)
	if err != nil || !info.IsDir() {
		return "", false
	}
	// The directory handed to MountPersonalized is the Restore directory itself.
	if _, err = os.Stat(filepath.Join(base, buildManifestFile)); err == nil {
		return base, true
	}
	var restoreDirs []string
	_ = filepath.Walk(base, func(p string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() || info.Name() != buildManifestFile {
			return nil
		}
		dir := filepath.Dir(p)
		if filepath.Base(dir) == "Restore" {
			restoreDirs = append(restoreDirs, dir)
		}
		return nil
	})
	if len(restoreDirs) == 0 {
		return "", false
	}
	sort.Strings(restoreDirs)
	ddiName := func(restoreDir string) string {
		return filepath.Base(filepath.Dir(restoreDir))
	}
	for _, dir := range restoreDirs {
		if ddiName(dir) == personalizedDDIName {
			return dir, true
		}
	}
	for _, dir := range restoreDirs {
		if strings.Contains(ddiName(dir), personalizedDDIName) {
			return dir, true
		}
	}
	return restoreDirs[0], true
}

func downloadFile(path, url string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	client := &http.Client{Timeout: 10 * time.Minute, Transport: http.DefaultTransport}
	resp, err := client.Get(url)
	if err != nil {
		return fmt.Errorf("download %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: unexpected status %d", url, resp.StatusCode)
	}
	tmp := path + ".partial"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, resp.Body)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("download %s: %w", url, copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return closeErr
	}
	if err = os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func unzip(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()
	dest = filepath.Clean(dest)
	if err = os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	for _, f := range r.File {
		name := filepath.Clean(f.Name)
		if name == "." || strings.HasPrefix(name, ".."+string(os.PathSeparator)) || name == ".." {
			return fmt.Errorf("unzip: illegal path %q", f.Name)
		}
		target := filepath.Join(dest, name)
		if !strings.HasPrefix(target, dest+string(os.PathSeparator)) && target != dest {
			return fmt.Errorf("unzip: illegal path %q", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err = os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err = os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		mode := f.Mode()
		if mode&os.ModePerm == 0 {
			mode = 0o644
		}
		out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
		if err != nil {
			rc.Close()
			return err
		}
		_, copyErr := io.Copy(out, rc)
		closeErr := out.Close()
		rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}
