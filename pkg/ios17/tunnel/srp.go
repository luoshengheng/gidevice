package tunnel

import (
	"crypto/sha512"
	"fmt"

	"github.com/tadglines/go-pkgs/crypto/srp"
)

type srpInfo struct {
	ClientPublic []byte
	ClientProof  []byte
	SessionKey   []byte
	c            *srp.ClientSession
}

// newSrpInfo starts an RFC 5054 3072-bit SRP session for Remote Pairing.
// The password is the fixed PIN the device expects ("000000").
func newSrpInfo(salt, publicKey []byte) (srpInfo, error) {
	s, err := srp.NewSRP("rfc5054.3072", sha512.New, func(salt, password []byte) []byte {
		h1 := sha512.New()
		h2 := sha512.New()
		_, _ = h2.Write([]byte(fmt.Sprintf("%s:%s", "Pair-Setup", string(password))))
		_, _ = h1.Write(salt)
		_, _ = h1.Write(h2.Sum(nil))
		return h1.Sum(nil)
	})
	if err != nil {
		return srpInfo{}, fmt.Errorf("newSrpInfo: initialize SRP: %w", err)
	}
	c := s.NewClientSession([]byte("Pair-Setup"), []byte("000000"))
	key, err := c.ComputeKey(salt, publicKey)
	if err != nil {
		return srpInfo{}, fmt.Errorf("newSrpInfo: compute session key: %w", err)
	}
	return srpInfo{
		ClientPublic: c.GetA(),
		ClientProof:  c.ComputeAuthenticator(),
		SessionKey:   key,
		c:            c,
	}, nil
}

func (s srpInfo) verifyServerProof(p []byte) bool {
	return s.c.VerifyServerAuthenticator(p)
}
