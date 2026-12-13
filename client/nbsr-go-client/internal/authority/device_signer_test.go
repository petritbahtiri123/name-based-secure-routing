package authority

import (
	"context"
	"errors"
	"testing"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// Synthetic metadata and MemorySigner exercise policy only. No token is opened.
func fixturePKCS11Observation(key identity.Signer, fresh FreshnessRequest) PKCS11DeviceObservation {
	return PKCS11DeviceObservation{
		Binding: PKCS11DeviceBinding{Operator: fresh.SourceOperator, Profile: fresh.Profile, Ref: key.KeyRef(),
			ModuleSHA256: [32]byte{1}, AccountSID: "fixture-account", TokenSerial: [16]byte{1}, ObjectID: "fixture-object"},
		UniquePair: true, PureEd25519: true, TokenResident: true, SignOnly: true, AlwaysSensitive: true, NeverExtractable: true, Active: true, Signer: key,
	}
}

func TestDeviceSignerPKCS11Policy(t *testing.T) {
	key, _, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 31, 1)
	o := fixturePKCS11Observation(key, FreshnessRequest{SourceOperator: "source.operator", Profile: "profile"})
	b := o.Binding
	for name, change := range map[string]func(*PKCS11DeviceObservation){
		"account":           func(v *PKCS11DeviceObservation) { v.Binding.AccountSID = "other" },
		"module":            func(v *PKCS11DeviceObservation) { v.Binding.ModuleSHA256[0]++ },
		"token":             func(v *PKCS11DeviceObservation) { v.Binding.TokenSerial[0]++ },
		"object":            func(v *PKCS11DeviceObservation) { v.Binding.ObjectID += "x" },
		"operator":          func(v *PKCS11DeviceObservation) { v.Binding.Operator = "other" },
		"profile":           func(v *PKCS11DeviceObservation) { v.Binding.Profile = "other" },
		"ambiguous":         func(v *PKCS11DeviceObservation) { v.UniquePair = false },
		"prehash":           func(v *PKCS11DeviceObservation) { v.PureEd25519 = false },
		"session key":       func(v *PKCS11DeviceObservation) { v.TokenResident = false },
		"multi use":         func(v *PKCS11DeviceObservation) { v.SignOnly = false },
		"sensitive unknown": func(v *PKCS11DeviceObservation) { v.AlwaysSensitive = false },
		"exportable":        func(v *PKCS11DeviceObservation) { v.NeverExtractable = false },
		"revoked":           func(v *PKCS11DeviceObservation) { v.Active = false },
	} {
		t.Run(name, func(t *testing.T) {
			result := o
			change(&result)
			lookup := b.lookup(func(context.Context, PKCS11DeviceBinding) (PKCS11DeviceObservation, error) { return result, nil })
			if k, err := lookup(context.Background(), b.Operator, b.Profile, b.Ref); err != ErrUnknownIdentity || k != nil {
				t.Fatal("accepted unsafe token observation")
			}
		})
	}
}

type fixtureMismatchedSigner struct {
	identity.Signer
	other identity.Signer
}

func (s fixtureMismatchedSigner) SignPurposeBound(ctx context.Context, p identity.Purpose, b []byte) ([]byte, error) {
	return s.other.SignPurposeBound(ctx, p, b)
}

// Model a provider that rotates the reference during the public key read.
type fixtureChangingReference struct {
	identity.Signer
	ref    identity.KeyRef
	signed bool
}

func (s *fixtureChangingReference) KeyRef() identity.KeyRef { return s.ref }

func (s *fixtureChangingReference) PublicKey(ctx context.Context) ([]byte, error) {
	s.ref.Generation++
	return s.Signer.PublicKey(ctx)
}

func (s *fixtureChangingReference) SignPurposeBound(ctx context.Context, p identity.Purpose, b []byte) ([]byte, error) {
	s.signed = true
	return s.Signer.SignPurposeBound(ctx, p, b)
}

func TestDeviceSignerRechecksScopeAndSignature(t *testing.T) {
	ctx := context.Background()
	original, _, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 31, 1)
	rotated, _, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 31, 2)
	different, _, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 32, 1)
	active := original
	calls := 0
	lookup := func(_ context.Context, op, profile string, ref identity.KeyRef) (identity.Signer, error) {
		calls++
		if op != "source.operator" || profile != "profile" || ref != original.KeyRef() {
			t.Fatal("lookup escaped scope")
		}
		if active == nil {
			return nil, errors.New("private provider diagnostic")
		}
		return active, nil
	}
	s := &deviceSigner{"source.operator", "profile", original.KeyRef(), lookup}
	msg := []byte("public test request")
	if _, err := s.SignPurposeBound(ctx, identity.PurposeTSProof, msg); !errors.Is(err, ErrInvalidKeyPurpose) || calls != 0 {
		t.Fatal("wrong purpose reached provider")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.PublicKey(canceled); !errors.Is(err, context.Canceled) || calls != 0 {
		t.Fatal("canceled lookup")
	}
	sign := func() ([]byte, error) { return s.SignPurposeBound(ctx, identity.PurposeDeviceACPRequest, msg) }
	if _, err := sign(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		key  identity.Signer
		want error
	}{
		{"rotated generation", rotated, ErrBindingMismatch},
		{"substituted signature", fixtureMismatchedSigner{original, different}, ErrBindingMismatch},
		{"unavailable or revoked", nil, ErrUnknownIdentity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			active = tc.key
			if sig, err := sign(); sig != nil || err != tc.want {
				t.Fatal("unexpected provider result")
			}
		})
	}
	t.Run("reference changes during public key read", func(t *testing.T) {
		key := &fixtureChangingReference{Signer: original, ref: original.KeyRef()}
		active = key
		if pub, err := s.PublicKey(ctx); pub != nil || err != ErrBindingMismatch {
			t.Error("accepted public key from changed reference")
		}
		key.ref = original.KeyRef()
		if sig, err := sign(); sig != nil || err != ErrBindingMismatch || key.signed {
			t.Error("changed reference reached signing")
		}
	})
	bad := s.ref
	bad.Thumbprint[0] ^= 1
	s.ref = bad
	s.lookup = func(context.Context, string, string, identity.KeyRef) (identity.Signer, error) {
		return fixtureWrongThumbprint{original, bad}, nil
	}
	if _, err := s.PublicKey(ctx); !errors.Is(err, ErrBindingMismatch) {
		t.Fatal("unverified public key")
	}
}

type fixtureWrongThumbprint struct {
	identity.Signer
	ref identity.KeyRef
}

func (s fixtureWrongThumbprint) KeyRef() identity.KeyRef { return s.ref }

func TestDeviceRuntimeRejectsFallback(t *testing.T) {
	key, _, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 31, 1)
	cfg := HTTPRuntimeConfig{Provider: HTTPProviderConfig{SourceOperator: "source.operator", Profile: "profile", Signer: key}}
	calls := 0
	b := fixturePKCS11Observation(key, FreshnessRequest{SourceOperator: cfg.Provider.SourceOperator, Profile: cfg.Provider.Profile}).Binding
	probe := func(context.Context, PKCS11DeviceBinding) (PKCS11DeviceObservation, error) {
		calls++
		return PKCS11DeviceObservation{}, errors.New("account denied")
	}
	if _, err := NewPKCS11HTTPClientRuntime(context.Background(), cfg, b, probe); !errors.Is(err, ErrInvalidAuthority) || calls != 0 {
		t.Fatal("accepted competing signer")
	}
	cfg.Provider.Signer = nil
	blank := b
	copy(blank.TokenSerial[:], "                ")
	if _, err := NewPKCS11HTTPClientRuntime(context.Background(), cfg, blank, probe); !errors.Is(err, ErrBindingMismatch) || calls != 0 {
		t.Fatal("blank token serial reached provider")
	}
	if _, err := NewPKCS11HTTPClientRuntime(context.Background(), cfg, b, probe); err != ErrUnknownIdentity || calls != 1 {
		t.Fatal("missing signer fallback")
	}
}
