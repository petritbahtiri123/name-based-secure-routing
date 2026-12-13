package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// deviceKeyLookup resolves an existing account-bound device key. The trusted
// provider owns all handles and enforces account, custody and revocation policy
// at signing time. Lookup must never provision or recover a missing key.
type deviceKeyLookup func(ctx context.Context, operator, profile string, ref identity.KeyRef) (identity.Signer, error)

// PKCS11DeviceBinding comes from trusted commissioning, never from a token
// search. ObjectID holds exact CKA_ID bytes, independent of the protocol key ID.
type PKCS11DeviceBinding struct {
	Operator, Profile string
	Ref               identity.KeyRef
	ModuleSHA256      [32]byte
	AccountSID        string
	TokenSerial       [16]byte
	ObjectID          string
}

// PKCS11DeviceObservation is a trusted adapter result, not wire evidence.
// Unknown or unreadable properties must leave the corresponding check false.
type PKCS11DeviceObservation struct {
	Binding                                          PKCS11DeviceBinding
	UniquePair, PureEd25519, TokenResident, SignOnly bool
	AlwaysSensitive, NeverExtractable, Active        bool
	Signer                                           identity.Signer
}

// The adapter must check module and account before touching a token. Returned
// signers own no open session. Each operation revalidates and closes its session.
type PKCS11DeviceProbe func(context.Context, PKCS11DeviceBinding) (PKCS11DeviceObservation, error)

func (b PKCS11DeviceBinding) lookup(probe PKCS11DeviceProbe) deviceKeyLookup {
	return func(ctx context.Context, operator, profile string, ref identity.KeyRef) (identity.Signer, error) {
		if operator != b.Operator || profile != b.Profile || ref != b.Ref {
			return nil, ErrBindingMismatch
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		o, err := probe(ctx, b)
		if err != nil || o.Binding != b || !o.UniquePair || !o.PureEd25519 || !o.TokenResident ||
			!o.SignOnly || !o.AlwaysSensitive || !o.NeverExtractable || !o.Active || isNilDependency(o.Signer) ||
			o.Signer.KeyRef() != ref {
			return nil, ErrUnknownIdentity
		}
		return o.Signer, nil
	}
}

type deviceSigner struct {
	operator, profile string
	ref               identity.KeyRef
	lookup            deviceKeyLookup
}

// NewPKCS11HTTPClientRuntime pins enrollment and ACP to one provisioned
// reference. A failed lookup cannot fall back to a caller-supplied signer.
func NewPKCS11HTTPClientRuntime(ctx context.Context, config HTTPRuntimeConfig, binding PKCS11DeviceBinding, probe PKCS11DeviceProbe) (*ClientRuntime, error) {
	ref := binding.Ref
	p := &config.Provider
	if p.Signer != nil || probe == nil || !validTextID(p.SourceOperator) || !validTextID(p.Profile) {
		return nil, ErrInvalidAuthority
	}
	if ref.Purpose != identity.PurposeDeviceACPRequest {
		return nil, ErrInvalidKeyPurpose
	}
	if ref.ID == ([32]byte{}) || ref.Thumbprint == ([32]byte{}) || ref.Generation == 0 {
		return nil, ErrUnknownIdentity
	}
	if binding.ModuleSHA256 == ([32]byte{}) || binding.AccountSID == "" ||
		len(bytes.Trim(binding.TokenSerial[:], " \x00")) == 0 || binding.ObjectID == "" ||
		binding.Operator != p.SourceOperator || binding.Profile != p.Profile {
		return nil, ErrBindingMismatch
	}
	signer := &deviceSigner{p.SourceOperator, p.Profile, ref, binding.lookup(probe)}
	if _, err := signer.PublicKey(ctx); err != nil {
		return nil, err
	}
	p.Signer = signer
	return NewHTTPClientRuntime(config)
}

func (s *deviceSigner) KeyRef() identity.KeyRef { return s.ref }

func (s *deviceSigner) resolve(ctx context.Context) (identity.Signer, ed25519.PublicKey, error) {
	if ctx == nil {
		return nil, nil, ErrInvalidAuthority
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	key, err := s.lookup(ctx, s.operator, s.profile, s.ref)
	if err != nil || isNilDependency(key) {
		return nil, nil, ErrUnknownIdentity
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if key.KeyRef() != s.ref {
		return nil, nil, ErrBindingMismatch
	}
	pub, err := key.PublicKey(ctx)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, nil, ErrUnknownIdentity
	}
	public := append(ed25519.PublicKey(nil), pub...)
	if key.KeyRef() != s.ref || sha256.Sum256(public) != s.ref.Thumbprint {
		return nil, nil, ErrBindingMismatch
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	return key, public, nil
}

func (s *deviceSigner) PublicKey(ctx context.Context) ([]byte, error) {
	_, pub, err := s.resolve(ctx)
	return pub, err
}

func (s *deviceSigner) SignPurposeBound(ctx context.Context, purpose identity.Purpose, message []byte) ([]byte, error) {
	if purpose != identity.PurposeDeviceACPRequest {
		return nil, ErrInvalidKeyPurpose
	}
	key, public, err := s.resolve(ctx)
	if err != nil {
		return nil, err
	}
	// Verify the exact purpose-bound bytes before any signature reaches HTTP.
	expected := appendEnrollmentRequestSignaturePayload(message)
	sig, err := key.SignPurposeBound(ctx, purpose, append([]byte(nil), message...))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrUnknownIdentity
	}
	signature := append([]byte(nil), sig...)
	if key.KeyRef() != s.ref || !ed25519.Verify(public, expected, signature) {
		return nil, ErrBindingMismatch
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return signature, nil
}
