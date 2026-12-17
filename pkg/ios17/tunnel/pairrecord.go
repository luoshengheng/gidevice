package tunnel

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"howett.net/plist"
)

type selfIdentity struct {
	Identifier string `plist:"identifier"`
	Irk        []byte `plist:"irk"`
	PrivateKey []byte `plist:"privateKey"`
	PublicKey  []byte `plist:"publicKey"`
}

func (s selfIdentity) publicKey() ed25519.PublicKey {
	return s.PublicKey
}

func (s selfIdentity) privateKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(s.PrivateKey)
}

// peerInfo is the remote-pairing record stored for one device.
type peerInfo struct {
	Identifier string `plist:"identifier"`
	Info       []byte `plist:"info"`
	Irk        []byte `plist:"irk"`
	Model      string `plist:"model"`
	Name       string `plist:"name"`
	PublicKey  []byte `plist:"publicKey"`
}

// PairRecordManager stores the host identity used for Remote Pairing.
// Records live under a directory (selfIdentity.plist plus peers/).
type PairRecordManager struct {
	selfId        selfIdentity
	peersLocation string
}

// NewPairRecordManager loads or creates a host identity at p.
func NewPairRecordManager(p string) (PairRecordManager, error) {
	if p == "" {
		return PairRecordManager{}, fmt.Errorf("NewPairRecordManager: empty directory")
	}
	peers := filepath.Join(p, "peers")
	if err := os.MkdirAll(peers, 0o755); err != nil {
		return PairRecordManager{}, fmt.Errorf("NewPairRecordManager: create %s: %w", peers, err)
	}
	selfId, err := getOrCreateSelfIdentity(filepath.Join(p, "selfIdentity.plist"))
	if err != nil {
		return PairRecordManager{}, fmt.Errorf("NewPairRecordManager: %w", err)
	}
	return PairRecordManager{selfId: selfId, peersLocation: peers}, nil
}

// StoreDeviceInfo writes a peer record. The current pairing flow does not
// need the device info after the session key is established; the method is
// here so a later decode of the device's encrypted info can persist it.
func (p PairRecordManager) StoreDeviceInfo(d peerInfo) error {
	if d.Identifier == "" {
		return fmt.Errorf("StoreDeviceInfo: empty identifier")
	}
	devicePath := filepath.Join(p.peersLocation, d.Identifier+".plist")
	f, err := os.OpenFile(devicePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("StoreDeviceInfo: open %s: %w", devicePath, err)
	}
	defer f.Close()
	if err := plist.NewEncoderForFormat(f, plist.BinaryFormat).Encode(d); err != nil {
		return fmt.Errorf("StoreDeviceInfo: encode: %w", err)
	}
	return nil
}

func readSelfIdentity(p string) (selfIdentity, error) {
	content, err := os.ReadFile(p)
	if err != nil {
		return selfIdentity{}, fmt.Errorf("read self identity: %w", err)
	}
	var s selfIdentity
	if _, err = plist.Unmarshal(content, &s); err != nil {
		return selfIdentity{}, fmt.Errorf("parse self identity: %w", err)
	}
	if s.Identifier == "" || len(s.PrivateKey) != ed25519.SeedSize {
		return selfIdentity{}, fmt.Errorf("self identity %s is incomplete", p)
	}
	return s, nil
}

func getOrCreateSelfIdentity(p string) (selfIdentity, error) {
	info, err := os.Stat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return createSelfIdentity(p)
		}
		return selfIdentity{}, fmt.Errorf("stat self identity: %w", err)
	}
	if info.IsDir() {
		return selfIdentity{}, fmt.Errorf("%s is a directory", p)
	}
	return readSelfIdentity(p)
}

func createSelfIdentity(p string) (selfIdentity, error) {
	irk := make([]byte, 16)
	if _, err := rand.Read(irk); err != nil {
		return selfIdentity{}, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return selfIdentity{}, fmt.Errorf("create self identity: %w", err)
	}
	si := selfIdentity{
		Identifier: strings.ToUpper(uuid.New().String()),
		Irk:        irk,
		PrivateKey: priv.Seed(),
		PublicKey:  pub,
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return selfIdentity{}, fmt.Errorf("create self identity file: %w", err)
	}
	defer f.Close()
	if err := plist.NewEncoderForFormat(f, plist.BinaryFormat).Encode(si); err != nil {
		return selfIdentity{}, fmt.Errorf("encode self identity: %w", err)
	}
	return si, nil
}
