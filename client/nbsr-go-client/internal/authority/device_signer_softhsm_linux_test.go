//go:build linux && connector_development && softhsm_fixture

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// Standalone, disposable guest only. A helper process owns each PKCS#11
// session. PINs and private IPC never enter command arguments or receipts.
type softInput struct {
	Pin, Serial string
	Public      map[string]string
}

type softSigner struct {
	input   *softInput
	binding PKCS11DeviceBinding
}

const softModule = "b4e608e4ff3158212e9446a2ee5b82c22d5faf15d4dcb8609635888837944ba6"

var errSoft = errors.New("SoftHSM fixture rejected operation")

func (s *softSigner) KeyRef() identity.KeyRef { return s.binding.Ref }
func (s *softSigner) call(ctx context.Context, op string, data []byte) ([]byte, []byte, error) {
	b := s.binding
	if os.Geteuid() != 65534 || b.AccountSID != "linux-uid:65534" || hex.EncodeToString(b.ModuleSHA256[:]) != softModule {
		return nil, nil, errSoft
	}
	req, err := json.Marshal(map[string]string{"op": op, "pin": s.input.Pin, "serial": hex.EncodeToString(b.TokenSerial[:]), "id": hex.EncodeToString([]byte(b.ObjectID)), "data": hex.EncodeToString(data), "thumb": hex.EncodeToString(b.Ref.Thumbprint[:])})
	if err != nil {
		return nil, nil, errSoft
	}
	child, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(child, "/usr/bin/python3", "-I", "-B", "/opt/s9/stage9_softhsm.py")
	cmd.Stdin = bytes.NewReader(req)
	out, err := cmd.Output()
	var r struct {
		Public, Signature, Module, Serial string
		UID                               int
	}
	if err != nil || json.Unmarshal(out, &r) != nil || r.Module != softModule || r.Serial != s.input.Serial || r.UID != os.Geteuid() {
		return nil, nil, errSoft
	}
	pub, err := hex.DecodeString(r.Public)
	if err != nil || len(pub) != 32 || sha256.Sum256(pub) != b.Ref.Thumbprint {
		return nil, nil, errSoft
	}
	sig, err := hex.DecodeString(r.Signature)
	if err != nil || (op == "sign" && len(sig) != 64) {
		return nil, nil, errSoft
	}
	return pub, sig, nil
}

func (s *softSigner) PublicKey(ctx context.Context) ([]byte, error) {
	p, _, err := s.call(ctx, "probe", nil)
	return p, err
}

func (s *softSigner) SignPurposeBound(ctx context.Context, p identity.Purpose, msg []byte) ([]byte, error) {
	if p != identity.PurposeDeviceACPRequest {
		return nil, ErrInvalidKeyPurpose
	}
	_, sig, err := s.call(ctx, "sign", appendEnrollmentRequestSignaturePayload(msg))
	return sig, err
}

// The pinned helper checks all object attributes before returning a public
// key. Eligibility is a separate fixture decision enforced by the ACP resolver.
func (s *softSigner) probe(ctx context.Context, b PKCS11DeviceBinding) (PKCS11DeviceObservation, error) {
	if b != s.binding {
		return PKCS11DeviceObservation{}, errSoft
	}
	if _, err := s.PublicKey(ctx); err != nil {
		return PKCS11DeviceObservation{}, err
	}
	return PKCS11DeviceObservation{Binding: b, UniquePair: true, PureEd25519: true, TokenResident: true, SignOnly: true, AlwaysSensitive: true, NeverExtractable: true, Active: true, Signer: s}, nil
}

func (s *softSigner) checked() identity.Signer {
	b := s.binding
	return &deviceSigner{b.Operator, b.Profile, b.Ref, b.lookup(s.probe)}
}

func (in *softInput) open(t *testing.T, scope FreshnessRequest, generation uint64) (*softSigner, [32]byte) {
	t.Helper()
	id := []byte{0x19, byte(generation)}
	public, err := hex.DecodeString(in.Public[hex.EncodeToString(id)])
	if err != nil || len(public) != 32 {
		t.Fatal("fixture public key")
	}
	serial, err := hex.DecodeString(in.Serial)
	if err != nil || len(serial) != 16 {
		t.Fatal("fixture token")
	}
	digest, _ := hex.DecodeString(softModule)
	ref := identity.KeyRef{ID: sha256.Sum256(id), Generation: generation, Purpose: identity.PurposeDeviceACPRequest, Thumbprint: sha256.Sum256(public)}
	binding := PKCS11DeviceBinding{Ref: ref, Operator: scope.SourceOperator, Profile: scope.Profile, AccountSID: "linux-uid:65534", ObjectID: string(id), ModuleSHA256: [32]byte(digest), TokenSerial: [16]byte(serial)}
	return &softSigner{in, binding}, [32]byte(public)
}

func TestDeviceSoftHSM(t *testing.T) {
	ctx := context.Background()
	if os.Args[len(os.Args)-1] == "stage9-reopen-fixture" {
		reopenDeviceFixture(t, func(f deviceRestartFixture) (EnrollmentStateStore, error) {
			store := NewMemoryEnrollmentStateStore()
			return store, store.Store(ctx, f.Device)
		}, func(ctx context.Context, cfg HTTPRuntimeConfig, f deviceRestartFixture) (*ClientRuntime, error) {
			var input softInput
			if json.Unmarshal(f.Input, &input) != nil {
				return nil, errSoft
			}
			s, _ := input.open(t, f.Fresh, f.Device.SigningKey.Generation)
			return NewPKCS11HTTPClientRuntime(ctx, cfg, s.binding, s.probe)
		})
		return
	}
	var input softInput
	if json.NewDecoder(os.Stdin).Decode(&input) != nil {
		t.Fatal("isolated guest input required")
	}
	f := newSourceOperatorRuntimeFixture(t, filepath.Join(idempotencyTestRoot(t), "idempotency.cbor"), nil)
	scope := FreshnessRequest{SourceOperator: f.request.Key.SourceOperator, Profile: f.request.Key.Profile}
	s, public := input.open(t, scope, 4)
	ref := s.KeyRef()
	f.requestSigner = s.checked()
	f.request.Device.SigningKey = ref
	f.requestKey.KID, f.requestKey.PublicKey, f.requestKey.Thumbprint = ref.ID, public, ref.Thumbprint
	_, server, cfg, fresh := httpRestartWithStore(t, f, NewMemoryEnrollmentStateStore())
	cfg.Provider.Signer = nil
	client, err := NewPKCS11HTTPClientRuntime(ctx, cfg, s.binding, s.probe)
	if err != nil {
		t.Fatal("token probe", err)
	}
	defer client.Close()
	if err = client.StartInitial(ctx, f.enrollmentRequest(), fresh); err != nil || !client.Ready() {
		t.Fatal("token enrollment", err)
	}
	t.Log("S9_ENROLLED")
	// Withdraw the private token directory only while no helper owns a session.
	const tokens = "/run/nbsr-stage9/tokens"
	const offline = "/run/nbsr-stage9/removed/active"
	entries, err := os.ReadDir(tokens)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		t.Fatal("token inventory")
	}
	path := filepath.Join(tokens, entries[0].Name())
	before := len(f.authority.operations())
	if err := os.Rename(path, offline); err != nil {
		t.Fatal("remove token")
	}
	refreshErr := client.Refresh(ctx, fresh)
	if err := os.Rename(offline, path); err != nil {
		t.Fatal("return token")
	}
	if !errors.Is(refreshErr, ErrUnknownIdentity) || client.Ready() || len(f.authority.operations()) != before {
		t.Fatal("removed token failed to withdraw readiness")
	}
	if _, err := client.Acquire(ctx, f.request); !errors.Is(err, ErrNotReady) {
		t.Fatal("removed token admitted work")
	}
	t.Log("S9_ACTIVE_REMOVAL")
	if err = client.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal("fixture input")
	}
	exerciseDeviceRestarts(t, f, server, cfg, fresh, "", raw)
	t.Log("S9_RESTARTS")
	exerciseDeviceLifecycle(t, f, func(g uint64) (identity.Signer, [32]byte, [32]byte) {
		k, pub := input.open(t, scope, g)
		return k.checked(), pub, k.KeyRef().ID
	}, s.checked())
	t.Log("S9_TRANSITIONS")
}
