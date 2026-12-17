package tunnel

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const untrustedTunnelServiceName = "com.apple.internal.dt.coredevice.untrusted.tunnelservice"

func newTunnelServiceWithXpc(xpcConn xpcConn, c io.Closer, pairRecords PairRecordManager) *tunnelService {
	return &tunnelService{
		xpcConn:        xpcConn,
		c:              c,
		controlChannel: newControlChannelReadWriter(xpcConn),
		pairRecords:    pairRecords,
	}
}

type tunnelService struct {
	xpcConn xpcConn
	c       io.Closer

	controlChannel *controlChannelReadWriter
	cipher         *cipherStream
	pairRecords    PairRecordManager
}

func (t *tunnelService) Close() error {
	if t.c == nil {
		return nil
	}
	return t.c.Close()
}

// ManualPair verifies an existing remote pairing or starts a new one.
// A new pairing asks the user to tap Trust on the device.
func (t *tunnelService) ManualPair() error {
	err := t.controlChannel.writeRequest(map[string]interface{}{
		"handshake": map[string]interface{}{
			"_0": map[string]interface{}{
				"hostOptions": map[string]interface{}{
					"attemptPairVerify": true,
				},
				"wireProtocolVersion": int64(19),
			},
		},
	})
	if err != nil {
		return fmt.Errorf("send attemptPairVerify: %w", err)
	}
	if _, err = t.controlChannel.read(); err != nil {
		return fmt.Errorf("read attemptPairVerify response: %w", err)
	}

	err = t.verifyPair()
	if err == nil {
		return nil
	}
	logf("pair verify failed, starting manual pairing: %v", err)

	if err = t.setupManualPairing(); err != nil {
		return fmt.Errorf("start manual pairing (unlock the device and tap Trust): %w", err)
	}
	sessionKey, err := t.setupSessionKey()
	if err != nil {
		return fmt.Errorf("SRP session: %w", err)
	}
	if err = t.exchangeDeviceInfo(sessionKey); err != nil {
		return fmt.Errorf("exchange device info: %w", err)
	}
	if err = t.setupCiphers(sessionKey); err != nil {
		return fmt.Errorf("session ciphers: %w", err)
	}
	if _, err = t.createUnlockKey(); err != nil {
		return fmt.Errorf("create unlock key: %w", err)
	}
	return nil
}

func (t *tunnelService) createTunnelListener() (tunnelListener, error) {
	logf("request QUIC tunnel listener")
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tunnelListener{}, err
	}
	der, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return tunnelListener{}, err
	}
	if t.cipher == nil {
		return tunnelListener{}, fmt.Errorf("createTunnelListener: pairing did not establish a cipher")
	}
	err = t.cipher.write(map[string]interface{}{
		"request": map[string]interface{}{
			"_0": map[string]interface{}{
				"createListener": map[string]interface{}{
					"key":                   der,
					"transportProtocolType": "quic",
				},
			},
		},
	})
	if err != nil {
		return tunnelListener{}, err
	}

	var listenerRes map[string]interface{}
	if err = t.cipher.read(&listenerRes); err != nil {
		return tunnelListener{}, err
	}
	createListener, err := getChildMap(listenerRes, "response", "_1", "createListener")
	if err != nil {
		return tunnelListener{}, err
	}
	port, ok := createListener["port"].(float64)
	if !ok || port == 0 {
		return tunnelListener{}, fmt.Errorf("createTunnelListener: no port in response")
	}
	devPublicKeyRaw, found := createListener["devicePublicKey"]
	if !found {
		return tunnelListener{}, fmt.Errorf("createTunnelListener: device did not return a public key")
	}
	devPublicKey, isString := devPublicKeyRaw.(string)
	if !isString {
		return tunnelListener{}, fmt.Errorf("createTunnelListener: device public key is %T", devPublicKeyRaw)
	}
	devPK, err := base64.StdEncoding.DecodeString(devPublicKey)
	if err != nil {
		return tunnelListener{}, err
	}
	publicKey, err := x509.ParsePKIXPublicKey(devPK)
	if err != nil {
		return tunnelListener{}, err
	}
	return tunnelListener{
		PrivateKey:      privateKey,
		DevicePublicKey: publicKey,
		TunnelPort:      uint64(port),
	}, nil
}

func (t *tunnelService) setupCiphers(sessionKey []byte) error {
	clientKey := make([]byte, 32)
	if _, err := hkdf.New(sha512.New, sessionKey, nil, []byte("ClientEncrypt-main")).Read(clientKey); err != nil {
		return err
	}
	serverKey := make([]byte, 32)
	if _, err := hkdf.New(sha512.New, sessionKey, nil, []byte("ServerEncrypt-main")).Read(serverKey); err != nil {
		return err
	}
	server, err := chacha20poly1305.New(serverKey)
	if err != nil {
		return err
	}
	client, err := chacha20poly1305.New(clientKey)
	if err != nil {
		return err
	}
	t.cipher = newCipherStream(t.controlChannel, client, server)
	return nil
}

func (t *tunnelService) setupManualPairing() error {
	buf := newTlvBuffer()
	buf.writeByte(typeMethod, 0x00)
	buf.writeByte(typeState, pairStateStartRequest)
	event := pairingData{
		data:            buf.bytes(),
		kind:            "setupManualPairing",
		startNewSession: true,
	}
	if err := t.controlChannel.writeEvent(&event); err != nil {
		return err
	}
	_, err := t.controlChannel.read()
	return err
}

func (t *tunnelService) readDeviceKey() (publicKey []byte, salt []byte, err error) {
	var pairing pairingData
	if err = t.controlChannel.readEvent(&pairing); err != nil {
		return nil, nil, err
	}
	publicKey, err = tlvReader(pairing.data).readCoalesced(typePublicKey)
	if err != nil {
		return nil, nil, err
	}
	salt, err = tlvReader(pairing.data).readCoalesced(typeSalt)
	if err != nil {
		return nil, nil, err
	}
	return publicKey, salt, nil
}

func (t *tunnelService) createUnlockKey() ([]byte, error) {
	err := t.cipher.write(map[string]interface{}{
		"request": map[string]interface{}{
			"_0": map[string]interface{}{
				"createRemoteUnlockKey": map[string]interface{}{},
			},
		},
	})
	if err != nil {
		return nil, err
	}
	var res map[string]interface{}
	if err = t.cipher.read(&res); err != nil {
		return nil, err
	}
	return nil, nil
}

func (t *tunnelService) verifyPair() error {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	tlv := newTlvBuffer()
	tlv.writeByte(typeState, pairStateStartRequest)
	tlv.writeData(typePublicKey, key.PublicKey().Bytes())
	event := pairingData{
		data:            tlv.bytes(),
		kind:            "verifyManualPairing",
		startNewSession: true,
	}
	if err = t.controlChannel.writeEvent(&event); err != nil {
		return err
	}

	var devP pairingData
	if err = t.controlChannel.readEvent(&devP); err != nil {
		return err
	}
	devicePublicKeyBytes, err := tlvReader(devP.data).readCoalesced(typePublicKey)
	if err != nil {
		return err
	}
	if len(devicePublicKeyBytes) == 0 {
		_ = t.controlChannel.writeEvent(pairVerifyFailed{})
		return fmt.Errorf("device did not send a pair-verify public key")
	}
	devicePublicKey, err := ecdh.X25519().NewPublicKey(devicePublicKeyBytes)
	if err != nil {
		return err
	}
	sharedSecret, err := key.ECDH(devicePublicKey)
	if err != nil {
		return err
	}

	derived := make([]byte, 32)
	if _, err = hkdf.New(sha512.New, sharedSecret, []byte("Pair-Verify-Encrypt-Salt"), []byte("Pair-Verify-Encrypt-Info")).Read(derived); err != nil {
		return err
	}
	ci, err := chacha20poly1305.New(derived)
	if err != nil {
		return err
	}

	selfID := t.pairRecords.selfId
	signBuf := bytes.NewBuffer(nil)
	_, _ = signBuf.Write(key.PublicKey().Bytes())
	_, _ = signBuf.WriteString(selfID.Identifier)
	_, _ = signBuf.Write(devicePublicKeyBytes)
	signature := ed25519.Sign(selfID.privateKey(), signBuf.Bytes())

	cTlv := newTlvBuffer()
	cTlv.writeData(typeSignature, signature)
	cTlv.writeData(typeIdentifier, []byte(selfID.Identifier))

	nonce := make([]byte, 12)
	copy(nonce[4:], "PV-Msg03")
	encrypted := ci.Seal(nil, nonce, cTlv.bytes(), nil)

	tlvOut := newTlvBuffer()
	tlvOut.writeByte(typeState, pairStateVerifyRequest)
	tlvOut.writeData(typeEncryptedData, encrypted)
	if err = t.controlChannel.writeEvent(&pairingData{
		data: tlvOut.bytes(),
		kind: "verifyManualPairing",
	}); err != nil {
		return err
	}

	var responseEvent pairingData
	if err = t.controlChannel.readEvent(&responseEvent); err != nil {
		return err
	}
	errRes, err := tlvReader(responseEvent.data).readCoalesced(typeError)
	if err != nil {
		return err
	}
	if len(errRes) > 0 {
		_ = t.controlChannel.writeEvent(pairVerifyFailed{})
		return tlvError(errRes[0])
	}
	return t.setupCiphers(sharedSecret)
}

type tunnelListener struct {
	PrivateKey      *rsa.PrivateKey
	DevicePublicKey interface{}
	TunnelPort      uint64
}

func (t *tunnelService) setupSessionKey() ([]byte, error) {
	devicePublicKey, deviceSalt, err := t.readDeviceKey()
	if err != nil {
		return nil, fmt.Errorf("read device public key: %w", err)
	}
	srp, err := newSrpInfo(deviceSalt, devicePublicKey)
	if err != nil {
		return nil, err
	}
	proofTlv := newTlvBuffer()
	proofTlv.writeByte(typeState, pairStateVerifyRequest)
	proofTlv.writeData(typePublicKey, srp.ClientPublic)
	proofTlv.writeData(typeProof, srp.ClientProof)
	if err = t.controlChannel.writeEvent(&pairingData{
		data: proofTlv.bytes(),
		kind: "setupManualPairing",
	}); err != nil {
		return nil, fmt.Errorf("send SRP proof: %w", err)
	}

	var proofPairingData pairingData
	if err = t.controlChannel.readEvent(&proofPairingData); err != nil {
		return nil, fmt.Errorf("read device SRP proof: %w", err)
	}
	serverProof, err := tlvReader(proofPairingData.data).readCoalesced(typeProof)
	if err != nil {
		return nil, fmt.Errorf("parse device proof: %w", err)
	}
	if !srp.verifyServerProof(serverProof) {
		return nil, fmt.Errorf("device SRP proof did not verify")
	}
	return srp.SessionKey, nil
}

func (t *tunnelService) exchangeDeviceInfo(sessionKey []byte) error {
	hkdfPairSetup := hkdf.New(sha512.New, sessionKey, []byte("Pair-Setup-Controller-Sign-Salt"), []byte("Pair-Setup-Controller-Sign-Info"))
	buf := bytes.NewBuffer(nil)
	if _, err := io.CopyN(buf, hkdfPairSetup, 32); err != nil {
		return err
	}
	_, _ = buf.WriteString(t.pairRecords.selfId.Identifier)
	_, _ = buf.Write(t.pairRecords.selfId.publicKey())
	signature := ed25519.Sign(t.pairRecords.selfId.privateKey(), buf.Bytes())

	deviceInfo, err := encodeOpack(map[string]interface{}{
		"accountID":                   t.pairRecords.selfId.Identifier,
		"altIRK":                      []byte{0x5e, 0xca, 0x81, 0x91, 0x92, 0x02, 0x82, 0x00, 0x11, 0x22, 0x33, 0x44, 0xbb, 0xf2, 0x4a, 0xc8},
		"btAddr":                      "FF:DD:99:66:BB:AA",
		"mac":                         []byte{0xff, 0x44, 0x88, 0x66, 0x33, 0x99},
		"model":                       "gidevice",
		"name":                        "gidevice",
		"remotepairing_serial_number": "remote-serial",
	})
	if err != nil {
		return err
	}

	deviceInfoTlv := newTlvBuffer()
	deviceInfoTlv.writeData(typeSignature, signature)
	deviceInfoTlv.writeData(typePublicKey, t.pairRecords.selfId.publicKey())
	deviceInfoTlv.writeData(typeIdentifier, []byte(t.pairRecords.selfId.Identifier))
	deviceInfoTlv.writeData(typeInfo, deviceInfo)

	setupKey := make([]byte, 32)
	if _, err = hkdf.New(sha512.New, sessionKey, []byte("Pair-Setup-Encrypt-Salt"), []byte("Pair-Setup-Encrypt-Info")).Read(setupKey); err != nil {
		return err
	}
	aead, err := chacha20poly1305.New(setupKey)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	copy(nonce[4:], "PS-Msg05")
	encrypted := aead.Seal(nil, nonce, deviceInfoTlv.bytes(), nil)

	encryptedTlv := newTlvBuffer()
	encryptedTlv.writeByte(typeState, 0x05)
	encryptedTlv.writeData(typeEncryptedData, encrypted)
	if err = t.controlChannel.writeEvent(&pairingData{
		data:        encryptedTlv.bytes(),
		kind:        "setupManualPairing",
		sendingHost: "SL-1876",
	}); err != nil {
		return err
	}

	var encRes pairingData
	if err = t.controlChannel.readEvent(&encRes); err != nil {
		return err
	}
	encrData, err := tlvReader(encRes.data).readCoalesced(typeEncryptedData)
	if err != nil {
		return err
	}
	copy(nonce[4:], "PS-Msg06")
	if _, err = aead.Open(nil, nonce, encrData, nil); err != nil {
		return fmt.Errorf("decrypt device info: %w", err)
	}
	return nil
}
