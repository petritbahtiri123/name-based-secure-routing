package authority

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
)

// Populated from the validated, immutable config and separately provisioned
// installation record. The caller must use these exact endpoints at runtime.
type localStartupConfig struct {
	installation, configDigest [32]byte
	sourceOperator, profile    string
	gateway, proxy, origin     netip.AddrPort
}

func (c localStartupConfig) binding() ([32]byte, error) {
	if c.installation == ([32]byte{}) || c.configDigest == ([32]byte{}) ||
		!validTextID(c.sourceOperator) || !validTextID(c.profile) ||
		c.gateway == c.proxy || c.gateway == c.origin || c.proxy == c.origin {
		return [32]byte{}, ErrInvalidAuthority
	}
	data := append([]byte("NBSR-LOCAL-OPERATOR-BINDING-v1\x00"), c.installation[:]...)
	data = append(data, c.configDigest[:]...)
	for _, text := range []string{c.sourceOperator, c.profile} {
		data = binary.BigEndian.AppendUint32(data, uint32(len(text)))
		data = append(data, text...)
	}
	for _, endpoint := range [...]netip.AddrPort{c.gateway, c.proxy, c.origin} {
		if endpoint.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) || endpoint.Port() == 0 {
			return [32]byte{}, ErrInvalidAuthority
		}
		data = binary.BigEndian.AppendUint16(data, endpoint.Port())
	}
	return sha256.Sum256(data), nil
}

func (c localStartupConfig) expectation(key [32]byte) (localStartupExpectation, error) {
	binding, err := c.binding()
	if err != nil || key == ([32]byte{}) {
		return localStartupExpectation{}, ErrInvalidAuthority
	}
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil || challenge == ([32]byte{}) {
		return localStartupExpectation{}, ErrInvalidAuthority
	}
	return localStartupExpectation{binding: binding, challenge: challenge, key: key}, nil
}
