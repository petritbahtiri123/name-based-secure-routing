//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func TestCommissionedSourceBinaryBootstrap(t *testing.T) {
	now := uint64(time.Now().Unix())
	c := commissionedSourceBootstrap{Gateway: bytes32ForSeed(0xe1), GatewayDir: filepath.Join(t.TempDir(), "authority-v3"), RouteKID: []byte("test-route")}
	for i := range c.SourcePins {
		c.SourcePins[i] = bytes32ForSeed(byte(0xe2 + i))
	}
	for i := 0; i < 32; i++ {
		signer, pub, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, byte(0x20+i), 4)
		req := validACPRequest(signer.KeyRef())
		req.Device.ID = bytes32ForSeed(byte(0x20 + i))
		req.Device.CredentialGeneration = req.Device.SigningKey.Generation
		req.Device.CredentialNotBefore, req.Device.CredentialExpiresAt = now-60, now+600
		c.Devices = append(c.Devices, req.Device)
		c.Public = append(c.Public, pub)
		if i == 0 {
			c.Route = cloneACPRequest(req)
			c.Route.Device = identity.DeviceIdentity{}
			c.Route.Key.DeviceID, c.Route.Key.DeviceGeneration = [32]byte{}, 0
		}
	}
	encode := func(s commissionedSourceBootstrap) []byte {
		raw, e := json.Marshal(s)
		if e != nil {
			t.Fatal(e)
		}
		return append(raw, '\n')
	}
	decode := func(raw []byte) error {
		_, e := readCommissionedSourceBootstrap(bufio.NewReaderSize(bytes.NewReader(raw), commissionedSourceBootstrapMax))
		return e
	}
	if e := decode(encode(c)); e != nil {
		t.Fatal("bounded 32 roster failed", e)
	}
	one := c
	one.Devices = one.Devices[:1]
	one.Public = one.Public[:1]
	if e := decode(encode(one)); e != nil {
		t.Fatal("one client roster failed", e)
	}
	more := c
	more.Devices = append(append([]identity.DeviceIdentity{}, c.Devices...), c.Devices[0])
	more.Public = append(append([][32]byte{}, c.Public...), c.Public[0])
	duplicate := c
	duplicate.Devices = append([]identity.DeviceIdentity{}, c.Devices...)
	duplicate.Devices[1] = duplicate.Devices[0]
	wrongPub := c
	wrongPub.Public = append([][32]byte{}, c.Public...)
	wrongPub.Public[0][0] ^= 1
	missingPin := c
	missingPin.SourcePins[0] = [32]byte{}
	swappedPin := c
	swappedPin.SourcePins[0] = c.Gateway
	wrongPath := c
	wrongPath.GatewayDir = "/tmp"
	noRouteKID := c
	noRouteKID.RouteKID = nil
	empty := c
	empty.Devices = nil
	empty.Public = nil
	for name, rejected := range map[string]commissionedSourceBootstrap{"over-capacity": more, "duplicate": duplicate, "wrong-public": wrongPub, "missing-pin": missingPin, "gateway-pin-reuse": swappedPin, "wrong-directory": wrongPath, "no-route-kid": noRouteKID, "empty": empty} {
		t.Run(name, func(t *testing.T) {
			if e := decode(encode(rejected)); e == nil {
				t.Fatal("invalid bootstrap accepted")
			}
		})
	}
	valid := encode(c)
	for _, raw := range [][]byte{append([]byte{' '}, valid...), append([]byte("{\"Route\":null,"), valid[1:]...), append(bytes.Repeat([]byte{' '}, commissionedSourceBootstrapMax), '\n')} {
		if e := decode(raw); e == nil {
			t.Fatal("noncanonical or oversized accepted")
		}
	}
}

func TestCommissionedSourceBinaryInvalidLaunch(t *testing.T) {
	binary := os.Getenv("NBSR_COMMISSIONED_SOURCE_BINARY_TEST")
	if binary == "" {
		t.Skip("pinned separately built source binary only")
	}
	raw, e := os.ReadFile(binary)
	sum := sha256.Sum256(raw)
	if e != nil || hex.EncodeToString(sum[:]) != os.Getenv("NBSR_COMMISSIONED_SOURCE_BINARY_SHA256") {
		t.Fatal("binary pin mismatch")
	}
	profile := wirepeer.RoadmapAuthorityV3CommissionedProfileName
	for _, args := range [][]string{{}, {"serve", "legacy", "admin"}, {"provision", "legacy"}, {"serve", profile, "viewer"}, {"serve", profile, "admin"}} {
		root := idempotencyTestRoot(t)
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Dir = root
		cmd.Env = []string{}
		out, e := cmd.Output()
		if e == nil || len(out) != 0 {
			t.Fatal("invalid launch returned bootstrap ready")
		}
		entries, e := os.ReadDir(root)
		if e != nil || len(entries) != 0 {
			t.Fatal("invalid launch changed root")
		}
	}
}
