//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync/atomic"
	"time"

	quic "github.com/quic-go/quic-go"
	"nbsr.local/interop/nbsr-go-peer/internal/authority"
	"nbsr.local/interop/nbsr-go-peer/internal/streamcredit"
)

// RoadmapSharedACPAdmission is a bounded joined synthetic test harness. The
// trusted source fixture supplies actual ACP-issued grants for its independently
// verified enrolled identities; the gateway never creates or substitutes grants.
// The private TLS and transport PoP keys are client-side fixture material.
// This is not a remote enrollment API or a renewable/durable gateway deployment.
func RoadmapSharedACPAdmission(ctx context.Context, root string, issuer [32]byte, ids [][32]byte, target int,
	issue func(context.Context, [32]byte, [32]byte) ([]byte, error),
	before, confirmed func(context.Context, [32]byte, [32]byte) error) error {
	return roadmapSharedACPAdmission(ctx, root, issuer, ids, target, issue, before, confirmed, nil, nil)
}

// Issue is the owned client's actual HTTP/2 ACP Renew call, outside the
// gateway mutation lock. Confirmed is a local durable source callback only,
// invoked after independently verified gateway application, before delivery.
var ErrRoadmapPreparedV2NoACK = errors.New("isolated source prepared; no ACK issued")

type RoadmapACPRenewalHooks struct {
	Issue                      func(context.Context, [32]byte, [32]byte, uint64, uint64) ([]byte, error)
	Confirmed                  func(context.Context, [32]byte, [32]byte, [32]byte, uint64, []byte) (RoadmapACPCommitOutcome, error)
	SourceCommitPin            [32]byte
	ExpectFailedTarget         bool // explicit negative-test case; no production behavior
	WithdrawalConfirmed        func(context.Context, [32]byte, [32]byte, [32]byte, uint64) error
	VerifyRecovery             func(context.Context, RoadmapACPRecoveryContext) error
	VerifyCommitRecovery       func(context.Context, RoadmapACPCommitRecoveryContext, []RoadmapACPCommitRecovered) error
	ReceiptSignerPin           [32]byte
	OpenReceiptSigner          func() (ed25519.PrivateKey, error)
	ColdJournalPolicy          [32]byte
	FailJournalTarget          bool
	FailCommitTarget           bool
	OutsideConfirmationV2      bool // opt-in isolated lab only
	RevokeDuringConfirmationV2 bool
	PreparedWithdrawalV2       bool
	ExpiryWithdrawalV2         bool
	AnchorFailureV2            bool // joined failure assertion only
	AnchorStoreFailureV2       bool // joined fixture: missing evidence directory only for target
	AnchorTimeoutV2            bool // joined fixture: valid proof returned after cooperative deadline
	CompactEvidenceV3          bool
	CompactAdmissionV3         bool
	CompactAdmissionFaultV3    bool
	CompactRoundsV3            uint8 // zero means original one-renewal fixture; three/four only in isolated positive V3 rehearsal
	CompactPromotionFaultV3    bool
	CompactRetirementV3        *RoadmapCompactV3RetirementHooks
	CompactAnchorV3            func(context.Context, RoadmapCompactV3Profile, RoadmapCompactV3AnchorRequest) ([]byte, error)
	ConfirmCompactAnchorV3     func(context.Context, RoadmapCompactV3RecoveryContext, RoadmapCompactV3RecoveryContext, RoadmapCompactV3Reservations) error
	RecoverCompactAnchorV3     func(context.Context, RoadmapCompactV3RecoveryContext) ([32]byte, error)
	VerifyCompactPromotionV3   func(context.Context, RoadmapCompactV3RecoveryContext, RoadmapCompactV3Reservations) error
	RetentionV2                *RoadmapACPRetentionHooksV2
	VerifyRetentionRecoveryV2  func(context.Context, RoadmapACPCommitRecoveryContext, string) error
	ConfirmWithdrawalV2        func(context.Context, RoadmapACPWithdrawalV2RecoveryContext) error
}

func RoadmapSharedACPRenewal(ctx context.Context, root string, issuer [32]byte, ids [][32]byte, target int,
	issue func(context.Context, [32]byte, [32]byte) ([]byte, error),
	before, confirmed func(context.Context, [32]byte, [32]byte) error,
	hooks RoadmapACPRenewalHooks) error {
	if hooks.Issue == nil || hooks.Confirmed == nil || hooks.SourceCommitPin == ([32]byte{}) || hooks.ColdJournalPolicy == ([32]byte{}) || hooks.OpenReceiptSigner == nil {
		return errLiveLab
	}
	if (hooks.PreparedWithdrawalV2 || hooks.ExpiryWithdrawalV2) && !hooks.RevokeDuringConfirmationV2 {
		return errLiveLab
	}
	if (hooks.CompactAnchorV3 != nil) != (hooks.VerifyCompactPromotionV3 != nil) {
		return errLiveLab
	}
	if hooks.RecoverCompactAnchorV3 != nil && hooks.ConfirmCompactAnchorV3 == nil {
		return errLiveLab
	}
	if hooks.ConfirmCompactAnchorV3 != nil && hooks.CompactAnchorV3 == nil {
		return errLiveLab
	}
	if hooks.CompactAnchorV3 != nil && !hooks.CompactEvidenceV3 {
		return errLiveLab
	}
	if hooks.CompactRetirementV3 != nil && ((hooks.CompactRoundsV3 != 3 && hooks.CompactRoundsV3 != 4) || hooks.CompactAnchorV3 == nil || hooks.RetentionV2 == nil || hooks.ExpectFailedTarget || hooks.CompactRetirementV3.Issue == nil || hooks.CompactRetirementV3.Prepare == nil || hooks.CompactRetirementV3.Confirm == nil || hooks.CompactRetirementV3.Verify == nil) {
		return errLiveLab
	}
	if hooks.CompactRoundsV3 != 0 && ((hooks.CompactRoundsV3 != 3 && hooks.CompactRoundsV3 != 4) || (hooks.CompactRoundsV3 == 4 && hooks.CompactRetirementV3 == nil) || !hooks.CompactEvidenceV3 || hooks.CompactAnchorV3 == nil || hooks.ExpectFailedTarget) {
		return errLiveLab
	}
	if hooks.CompactPromotionFaultV3 && (!hooks.CompactEvidenceV3 || hooks.CompactAnchorV3 == nil || !hooks.AnchorFailureV2 || !hooks.ExpectFailedTarget) {
		return errLiveLab
	}
	if hooks.CompactAdmissionV3 && (!hooks.CompactEvidenceV3 || hooks.ConfirmCompactAnchorV3 == nil || hooks.RetentionV2 == nil || !hooks.OutsideConfirmationV2) {
		return errLiveLab
	}
	if hooks.CompactAdmissionFaultV3 && (!hooks.CompactAdmissionV3 || !hooks.ExpectFailedTarget || !hooks.AnchorFailureV2 || hooks.CompactPromotionFaultV3) {
		return errLiveLab
	}
	if hooks.CompactEvidenceV3 && (hooks.RetentionV2 == nil || (hooks.ExpectFailedTarget && !hooks.CompactPromotionFaultV3 && !hooks.CompactAdmissionFaultV3) || !hooks.OutsideConfirmationV2) {
		return errLiveLab
	}
	if hooks.AnchorTimeoutV2 && (!hooks.AnchorFailureV2 || hooks.AnchorStoreFailureV2) {
		return errLiveLab
	}
	if hooks.AnchorStoreFailureV2 && !hooks.AnchorFailureV2 {
		return errLiveLab
	}
	if hooks.AnchorFailureV2 && (hooks.RetentionV2 == nil || hooks.RevokeDuringConfirmationV2) {
		return errLiveLab
	}
	if hooks.RetentionV2 != nil && (!hooks.OutsideConfirmationV2 || hooks.RetentionV2.Config.SourcePin != hooks.SourceCommitPin || !validRoadmapRetentionConfigV2(hooks.RetentionV2.Config) || hooks.RetentionV2.ExpectedHead == nil || hooks.RetentionV2.Readback == nil) {
		return errLiveLab
	}
	if (hooks.RevokeDuringConfirmationV2 || hooks.AnchorFailureV2) && (!hooks.OutsideConfirmationV2 || !hooks.ExpectFailedTarget || hooks.ConfirmWithdrawalV2 == nil) {
		return errLiveLab
	}
	if hooks.ConfirmWithdrawalV2 != nil && !hooks.RevokeDuringConfirmationV2 && !hooks.AnchorFailureV2 {
		return errLiveLab
	}
	return roadmapSharedACPAdmission(ctx, root, issuer, ids, target, issue, before, confirmed, &hooks, nil)
}

func roadmapSharedACPAdmission(ctx context.Context, root string, issuer [32]byte, ids [][32]byte, target int,
	issue func(context.Context, [32]byte, [32]byte) ([]byte, error),
	before, confirmed func(context.Context, [32]byte, [32]byte) error, hooks *RoadmapACPRenewalHooks, cold *RoadmapACPColdHooks) (result error) {
	if ctx == nil || ctx.Err() != nil || issuer == ([32]byte{}) || len(ids) != 2 || target < 0 || target >= len(ids) ||
		ids[0] == ([32]byte{}) || ids[1] == ([32]byte{}) || ids[0] == ids[1] || issue == nil || before == nil || confirmed == nil {
		return errLiveLab
	}
	scope := ingressRouteScope{"source.operator", "edge-a", "target.operator", "edge-b", "service.internal", "nbsr-roadmap-test-route", 443}
	operatorPub, operator, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	defer clear(operator)
	gate := &liveLabGate{installation: randomFixtureID(), operator: operatorPub, floor: root, capacity: splitMultiMaxDevices, commissioned: &scope}
	var receiptKey ed25519.PublicKey
	if hooks != nil && hooks.OpenReceiptSigner != nil {
		key, e := hooks.OpenReceiptSigner()
		if e != nil {
			return e
		}
		defer clear(key)
		if hooks.ReceiptSignerPin == issuer || bytes.Equal(hooks.ReceiptSignerPin[:], operatorPub) || hooks.SourceCommitPin == issuer || hooks.SourceCommitPin == hooks.ReceiptSignerPin || bytes.Equal(hooks.SourceCommitPin[:], operatorPub) {
			return errLiveLab
		}
		receiptKey, err = gate.enablePinnedWithdrawalReceipts(key, hooks.ReceiptSignerPin)
		clear(key)
	} else {
		if hooks != nil && hooks.ReceiptSignerPin != ([32]byte{}) {
			return errLiveLab
		}
		receiptKey, err = gate.enableWithdrawalReceipts()
	}
	if err != nil {
		return err
	}

	defer clear(gate.withdrawalSigner)
	var a *splitMultiAuthority
	if hooks != nil {
		receiptDir := filepath.Join(root, "withdrawals")
		if e := os.Mkdir(receiptDir, 0700); e != nil {
			return e
		}
		registry, e := newSplitDeviceRegistry(gate.installation, splitMultiMaxDevices, 2)
		if e != nil {
			return e
		}
		commitDir := filepath.Join(root, "source-commits")
		if e := os.Mkdir(commitDir, 0700); e != nil {
			return e
		}
		a = &splitMultiAuthority{registry: registry, gate: gate, operator: operator, grants: make(map[string]*splitMultiAuthorization, splitMultiMaxDevices), capabilities: make(map[string][32]byte),
			renewal:    &renewalLabState{entitlements: make(map[string]int64), leases: make(map[string]*renewalLabLease), usedGrants: make(map[[32]byte]bool), lastUnix: time.Now().Unix()},
			acpRenewal: &acpRenewalLab{issuer: issuer[:], pin: receiptKey, candidates: make(map[[32]byte]acpRenewalCandidate), confirmed: hooks.Confirmed, sourcePin: hooks.SourceCommitPin, commitDir: commitDir, withdrawalDir: receiptDir, savedWithdrawals: make(map[[32]byte]bool, splitMultiMaxDevices)}}
		gate.renewal = a
	}
	server, err := fixtureLeafUntil(scope.destinationEdge, x509.ExtKeyUsageServerAuth, 3*time.Minute)
	if err != nil {
		return err
	}
	var hits, compactProbeHits atomic.Int32
	release := make(chan struct{})
	advanced := make(chan struct{})
	pendingPulse := [4]chan struct{}{make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})}
	pulseRounds := 1
	if hooks != nil && hooks.CompactRoundsV3 >= 3 {
		pulseRounds = int(hooks.CompactRoundsV3)
	}
	timeoutPulse := make(chan struct{})
	var timeoutPending, timeoutObserved atomic.Bool
	stopped := make(chan struct{}, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hooks != nil && hooks.CompactAdmissionV3 && (r.Header.Get("X-NBSR-Lab-Request-ID") == fmt.Sprintf("%032x", 100) || r.Header.Get("X-NBSR-Lab-Request-ID") == fmt.Sprintf("%032x", 101)) {
			compactProbeHits.Add(1)
			w.Header().Set("Content-Length", "2")
			_, _ = io.WriteString(w, "V3")
			return
		}
		index := int(hits.Add(1)) - 1
		if cold != nil && index == 2 {
			_, _ = io.WriteString(w, "R")
			return
		}
		if index < 0 || index > 1 {
			http.Error(w, "unexpected", http.StatusForbidden)
			return
		}
		if index == target {
			defer func() { stopped <- struct{}{} }()
		}
		length := "2"
		if hooks != nil {
			length = "3"
			if hooks.OutsideConfirmationV2 {
				length = strconv.Itoa(3 + pulseRounds)
				if hooks.AnchorTimeoutV2 && index != target {
					length = "5"
				}
			}
		}
		w.Header().Set("Content-Length", length)
		_, _ = io.WriteString(w, "P")
		w.(http.Flusher).Flush()
		if hooks != nil {
			if hooks.OutsideConfirmationV2 {
				for round := 0; round < pulseRounds; round++ {
					select {
					case <-pendingPulse[round]:
						_, _ = io.WriteString(w, "W")
						w.(http.Flusher).Flush()
					case <-r.Context().Done():
						return
					case <-ctx.Done():
						return
					}
				}
			}
			if hooks.AnchorTimeoutV2 && index != target {
				select {
				case <-timeoutPulse:
					_, _ = io.WriteString(w, "T")
					w.(http.Flusher).Flush()
				case <-r.Context().Done():
					return
				case <-ctx.Done():
					return
				}
			}
			select {
			case <-advanced:
				_, _ = io.WriteString(w, "M")
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			case <-ctx.Done():
				return
			}
		}
		if index == target {
			<-r.Context().Done()
			return
		}
		select {
		case <-release:
			_, _ = io.WriteString(w, "Q")
		case <-r.Context().Done():
		case <-ctx.Done():
		}
	}))
	defer origin.Close()
	// The floor owns only revision markers; client private files stay separate.
	floor := filepath.Join(root, "floor")
	if err = os.Mkdir(floor, 0700); err != nil {
		return err
	}
	gate.floor = floor
	if hooks != nil && hooks.ColdJournalPolicy != ([32]byte{}) {
		if cold != nil || a == nil {
			return errLiveLab
		}
		journal := filepath.Join(root, "renewal-checkpoint")
		if err = os.Mkdir(journal, 0700); err != nil {
			return err
		}
		a.acpRenewal.policy = hooks.ColdJournalPolicy
		if err = gate.enableRenewableColdJournal(journal, issuer, hooks.ColdJournalPolicy); err != nil {
			return err
		}
		if hooks.OutsideConfirmationV2 {
			if (hooks.ExpectFailedTarget != (hooks.RevokeDuringConfirmationV2 || hooks.AnchorFailureV2)) || hooks.FailJournalTarget || hooks.FailCommitTarget {
				return errLiveLab
			}
			if err = gate.enableACPWithdrawalV2(); err != nil {
				return err
			}
			dir := filepath.Join(root, "withdrawals-v2")
			if err = os.Mkdir(dir, 0700); err != nil {
				return err
			}
			a.acpRenewal.withdrawalV2Dir = dir
			a.acpRenewal.pendingV2 = make(map[string]*acpPendingV2Confirmation, a.registry.capacity)
			if hooks.RetentionV2 != nil {
				c := hooks.RetentionV2.Config
				for _, p := range [][32]byte{issuer, [32]byte(receiptKey), [32]byte(operatorPub)} {
					if c.AnchorPin == p || c.ClockPin == p {
						return errLiveLab
					}
				}
				proofDir := filepath.Join(root, "retention-proof-v2")
				if e := os.Mkdir(proofDir, 0700); e != nil {
					return e
				}
				copy := *hooks.RetentionV2
				a.acpRenewal.retentionV2 = &copy
				a.acpRenewal.retentionDirV2 = proofDir
			}
		}

	}
	if cold != nil {
		if hooks != nil {
			return errLiveLab
		}
		journal := filepath.Join(root, "cold-checkpoint")
		if err = os.Mkdir(journal, 0700); err != nil {
			return err
		}
		if err = gate.enableColdJournal(journal, issuer, cold.Policy); err != nil {
			return err
		}
	}
	if hooks != nil && hooks.CompactAdmissionV3 {
		c := hooks.RetentionV2.Config
		p := compactRetentionProfileV3{Version: compactV3ProfileName, Installation: gate.installation, Scope: c.Scope, GatewayScope: coldScopeDigest(gate.routeScope()), Policy: hooks.ColdJournalPolicy, SourceOperator: c.SourceOperator, SourceProfile: c.Profile, Service: scope.service, Operator: [32]byte(operatorPub), Gateway: [32]byte(receiptKey), Issuer: issuer, Source: c.SourcePin, Anchor: c.AnchorPin, Clock: c.ClockPin, OwnerCount: uint8(len(ids))}
		copy(p.Owners[:], ids)
		sort.Slice(p.Owners[:len(ids)], func(i, j int) bool { return bytes.Compare(p.Owners[i][:], p.Owners[j][:]) < 0 })
		if _, e := compactV3ProfileID(p); e != nil {
			return e
		}
		gate.compactAdmissionV3 = &compactV3AdmissionGate{profile: p}
	}
	var trace func(*http.Request) (string, bool)
	if hooks != nil && hooks.CompactAdmissionV3 {
		trace = func(r *http.Request) (string, bool) {
			id := r.Header.Get("X-NBSR-Lab-Request-ID")
			for _, n := range []int{1, 2, 100, 101} {
				if id == fmt.Sprintf("%032x", n) {
					return id, true
				}
			}
			return "", false
		}
	}
	gateway, err := bindLiveGatewayAt(ctx, gate, netip.MustParseAddrPort("127.0.0.1:0"), server, issuer, netip.MustParseAddrPort(origin.Listener.Addr().String()), trace)
	if err != nil {
		return err
	}
	defer func() {
		if gateway != nil {
			result = errors.Join(result, gateway.close())
		}
	}()
	clients := make([]*liveClientFixture, 2)
	bindings := make([]liveBinding, 2)
	snapshot := liveSnapshot{Installation: gate.installation, Service: scope.service, Revision: 1, Expires: time.Now().Add(3 * time.Minute).Unix()}
	apply := func(s liveSnapshot) error {
		raw, e := json.Marshal(s)
		if e != nil {
			return e
		}
		if a != nil {
			a.mu.Lock()
			defer a.mu.Unlock()
		}
		e = gate.apply(s, ed25519.Sign(operator, append([]byte(liveLabTag), raw...)))
		if e == nil && a != nil {
			a.revision = s.Revision
		}
		return e
	}
	// Initial empty signed policy permits neither client.
	if err = apply(snapshot); err != nil {
		return err
	}
	for i, id := range ids {
		client, e := makeLiveClientForScope(root, fmt.Sprintf("client-%d", i), server, 3*time.Minute, scope)
		if e != nil {
			return e
		}
		defer clear(client.proof)
		clients[i] = client
		proof := client.public()
		wire, e := issue(ctx, id, proof)
		if e != nil {
			return e
		}
		now := uint64(time.Now().Unix())
		grant, e := authority.VerifyRouteGrant(wire, issuer[:], []byte(scope.issuerKID), now)
		if e != nil || grant.Digest != sha256.Sum256(wire) || grant.ClientSessionKeyThumbprint != sha256.Sum256(proof[:]) ||
			grant.ServiceID != scope.service || len(grant.DestinationEdges) != 1 || grant.DestinationEdges[0] != scope.destinationEdge ||
			grant.AllowedTransport != "tcp" || len(grant.AllowedPorts) != 1 || grant.AllowedPorts[0] != scope.port ||
			grant.ExpiresAt <= now || grant.ExpiresAt-now > uint64(splitMultiMaxGrantTTL/time.Second) {
			return errLiveLab
		}
		if cold != nil && grant.PolicyHash != cold.Policy {
			return errLiveLab
		}
		owner := id
		bindings[i] = liveBinding{Leaf: client.tls.Certificate[0], Proof: proof, Digest: grant.Digest, Expires: int64(grant.ExpiresAt), ACPOwner: &owner}
		policy := ingressPolicy{issuer: issuer[:], proof: proof[:], digest: grant.Digest, scope: &scope}
		ready := client.ready
		ready.Endpoint = gateway.listener.Addr().String()
		client.client = &RoadmapRuntimeClient{Route: LocalHTTPRoute{Service: scope.service}, Transport: &roadmapEndpoint{scope: scope, ready: ready, policy: policy, wire: wire, proof: client.proof, cert: client.tls.Leaf}}
		if !sharedACPDenied(ctx, client) {
			return fmt.Errorf("pregrant not explicitly denied: %w", errLiveLab)
		}
		snapshot.Revision++
		if gate.compactAdmissionV3 != nil {
			// Only the genuinely verified initial ACP artifact can commission
			// this fixed owner. Policy application alone cannot add authority.
			gate.mu.Lock()
			ok := grant.PolicyHash == gate.compactAdmissionV3.profile.Policy && gate.compactAdmissionV3.commission(bindings[i], snapshot.Revision)
			gate.mu.Unlock()
			if !ok {
				return errLiveLab
			}
		}
		snapshot.Routes = append(snapshot.Routes, bindings[i])
		if e = apply(snapshot); e != nil {
			return e
		}
		if a != nil {
			a.mu.Lock()
			label := fmt.Sprintf("%x", id)
			if a.acpRenewal.policy != ([32]byte{}) && a.acpRenewal.policy != grant.PolicyHash {
				a.mu.Unlock()
				return errLiveLab
			}
			a.acpRenewal.policy = grant.PolicyHash
			a.grants[label] = &splitMultiAuthorization{binding: bindings[i], epoch: grant.NotBefore, revision: a.revision, at: time.Now()}
			a.renewal.entitlements[label] = time.Now().Add(3 * time.Minute).Unix()
			a.registry.mu.Lock()
			a.registry.rows[label] = &splitDeviceRow{label: label, fingerprint: sha256.Sum256(bindings[i].Leaf), state: "granted"}
			a.registry.mu.Unlock()
			a.mu.Unlock()
		}
	}
	// A signed policy cannot move the already admitted grant to another ACP ID.
	changed := snapshot
	changed.Revision++
	changed.Routes = append([]liveBinding(nil), snapshot.Routes...)
	wrong := ids[1]
	changed.Routes[0].ACPOwner = &wrong
	if apply(changed) == nil {
		return fmt.Errorf("cross-owner binding accepted: %w", errLiveLab)
	}
	// A fresh unregistered identity is also not a valid relabeling of
	// the same applied grant, even without a duplicate row.
	foreign := ids[0]
	foreign[0] ^= 0xff
	if foreign == ids[1] {
		foreign[1] ^= 0xff
	}
	changed.Routes[0].ACPOwner = &foreign
	if apply(changed) == nil {
		return fmt.Errorf("existing grant reassigned to another identity: %w", errLiveLab)
	}
	streams := make([]*splitMultiActiveStream, len(clients))
	for i, c := range clients {
		stream, e := splitMultiOpen(ctx, c.client, fmt.Sprintf("%032x", i+1))
		if e != nil {
			return e
		}
		streams[i] = stream
		defer stream.close()
		var first [1]byte
		if _, e = io.ReadFull(stream.body, first[:]); e != nil || first[0] != 'P' {
			return errLiveLab
		}
	}
	generation := uint64(1)
	var expectedCommitOutcomes []RoadmapACPCommitRecovered
	var latestProbe [2][]byte
	defer func() {
		for i := range latestProbe {
			clear(latestProbe[i])
		}
	}()
	var lateProof RoadmapACPCommitProof
	var compactCount, compactFailures atomic.Int32
	var compactDurable *compactV3JoinedDurable
	if hooks != nil {
		if hooks.CompactEvidenceV3 {
			if hooks.CompactAnchorV3 != nil {
				compactDurable = &compactV3JoinedDurable{store: compactV3Store{filepath.Join(root, "compact-v3-checkpoint"), filepath.Join(root, "compact-v3-anchor")}, provider: hooks.CompactAnchorV3, confirm: hooks.ConfirmCompactAnchorV3, recover: hooks.RecoverCompactAnchorV3}
				if hooks.CompactPromotionFaultV3 {
					compactDurable.faultOwner = ids[target]
				}
				if hooks.CompactAdmissionFaultV3 {
					compactDurable.admissionFaultOwner = ids[target]
				}

				if e := os.Mkdir(compactDurable.store.CheckpointDir, 0700); e != nil {
					return e
				}
				if e := os.Mkdir(compactDurable.store.AnchorDir, 0700); e != nil {
					return e
				}
			}
			// Read-only adapter for the real joined proof exchange. Capture
			// source ACK and independently requested head separately, before
			// the responder returns its readback. Does not activate V3.
			provider := a.acpRenewal.confirmed
			var observedACK atomic.Pointer[RoadmapACPCommitOutcome]
			var heldHead atomic.Pointer[RoadmapACPRetentionHeadV2]
			a.acpRenewal.confirmed = func(c context.Context, owner, prior, successor [32]byte, generation uint64, raw []byte) (RoadmapACPCommitOutcome, error) {
				ack, e := provider(c, owner, prior, successor, generation, raw)
				if e == nil {
					observedACK.Store(&ack)
				}
				return ack, e
			}
			expected := a.acpRenewal.retentionV2.ExpectedHead
			a.acpRenewal.retentionV2.ExpectedHead = func(c context.Context, rev uint64) (RoadmapACPRetentionHeadV2, error) {
				h, e := expected(c, rev)
				if e == nil {
					copy := h
					copy.Floor.SignedEvidence = bytes.Clone(h.Floor.SignedEvidence)
					heldHead.Store(&copy)
				}
				return h, e
			}
			reader := a.acpRenewal.retentionV2.Readback
			a.acpRenewal.retentionV2.Readback = func(c context.Context, ch RoadmapACPRetentionChallengeV2) ([]byte, error) {
				raw, e := reader(c, ch)
				if e != nil {
					return nil, e
				}
				h, ack := heldHead.Load(), observedACK.Load()
				if h == nil || ack == nil {
					return nil, errLiveLab
				}
				if e = compactV3CheckJoinedEvidence(c, a, ids, *h, ch, *ack, raw, compactDurable); e != nil {
					if errors.Is(e, errCompactV3ExpectedPromotionFault) {
						compactFailures.Add(1)
					}
					return nil, e
				}
				compactCount.Add(1)
				return raw, nil
			}
		}

		if hooks.AnchorTimeoutV2 {
			readback := a.acpRenewal.retentionV2.Readback
			a.acpRenewal.retentionV2.Readback = func(providerCtx context.Context, ch RoadmapACPRetentionChallengeV2) ([]byte, error) {
				raw, e := readback(providerCtx, ch)
				if e != nil || !timeoutPending.CompareAndSwap(true, false) {
					return raw, e
				}
				// This fixture cooperates with the context and returns the
				// genuine proof only after the deadline. No artificial revocation.
				deadline, ok := providerCtx.Deadline()
				if !ok || providerCtx.Err() != nil || time.Until(deadline) > acpRetentionProofBudgetV2 || !a.mu.TryLock() {
					return nil, errLiveLab
				}
				a.mu.Unlock()
				if !a.gate.mu.TryLock() {
					return nil, errLiveLab
				}
				a.gate.mu.Unlock()
				close(timeoutPulse)
				sibling := streams[1-target]
				stop := context.AfterFunc(providerCtx, func() { _ = sibling.peer.Close() })
				var pulse [1]byte
				_, e = io.ReadFull(sibling.body, pulse[:])
				if !stop() || e != nil || pulse[0] != 'T' || providerCtx.Err() != nil {
					return nil, fmt.Errorf("sibling pulse during live provider wait: %w", errLiveLab)
				}
				<-providerCtx.Done()
				if !errors.Is(providerCtx.Err(), context.DeadlineExceeded) || time.Now().Before(deadline) {
					return nil, errLiveLab
				}
				timeoutObserved.Store(true)
				return raw, nil
			}
		}

		if hooks.OutsideConfirmationV2 {
			provider := a.acpRenewal.confirmed
			a.acpRenewal.confirmed = func(confirmCtx context.Context, owner, prior, successor [32]byte, generation uint64, raw []byte) (RoadmapACPCommitOutcome, error) {
				if owner == ids[target] {
					// Actual TLS/QUIC admission of the provisional artifact is
					// denied, not a synthetic callback or transport timeout.
					var receipt renewalLabReceipt
					if json.Unmarshal(raw, &receipt) != nil || receipt.Body.Successor != successor {
						return RoadmapACPCommitOutcome{}, errLiveLab
					}
					copied := *clients[target]
					client := *copied.client
					endpoint := *client.Transport
					endpoint.policy.digest = successor
					endpoint.wire = bytes.Clone(receipt.Grant)
					client.Transport = &endpoint
					copied.client = &client
					if !sharedACPDenied(confirmCtx, &copied) {
						return RoadmapACPCommitOutcome{}, fmt.Errorf("pending successor not explicitly denied: %w", errLiveLab)
					}
					if generation == 0 || generation > uint64(pulseRounds) {
						return RoadmapACPCommitOutcome{}, errLiveLab
					}
					close(pendingPulse[generation-1])
					for _, s := range streams {
						// Both original application streams must carry bytes
						// before the external confirmation is even invoked.
						stop := context.AfterFunc(confirmCtx, func() { _ = s.peer.Close() })
						var pulse [1]byte
						_, e := io.ReadFull(s.body, pulse[:])
						if !stop() || e != nil || pulse[0] != 'W' {
							return RoadmapACPCommitOutcome{}, fmt.Errorf("pending pulse missing: %w", errLiveLab)
						}
					}
					if hooks.AnchorFailureV2 {
						ack, e := provider(confirmCtx, owner, prior, successor, generation, raw)
						if e != nil {
							return RoadmapACPCommitOutcome{}, e
						}
						proof, e := VerifyRoadmapACPCommitReceipt(raw, [32]byte(a.acpRenewal.pin), owner, prior, successor, generation, sha256.Sum256(receipt.Body.Request.Proof[:]), uint64(time.Now().Unix()))
						if e != nil || verifyACPCommitOutcome(ack, proof, [32]byte(a.acpRenewal.pin), a.acpRenewal.sourcePin) != nil {
							return RoadmapACPCommitOutcome{}, errLiveLab
						}
						a.mu.Lock()
						lateProof = proof
						a.mu.Unlock()
						if hooks.AnchorTimeoutV2 {
							timeoutPending.Store(true)
						}
						// Do not revoke in the fixture. The gateway must
						// reject actual bad anchor evidence despite this ACK.
						return ack, nil
					}
					if hooks.RevokeDuringConfirmationV2 {
						// Source first committed and signed a genuine successor ACK.
						// Keep that reply withheld from the gateway, then apply
						// the actual operator revoke at source and gateway.
						ack, callbackErr := provider(confirmCtx, owner, prior, successor, generation, raw)
						proof, e := VerifyRoadmapACPCommitReceipt(raw, [32]byte(a.acpRenewal.pin), owner, prior, successor, generation, sha256.Sum256(receipt.Body.Request.Proof[:]), uint64(time.Now().Unix()))
						if e != nil {
							return RoadmapACPCommitOutcome{}, e
						}
						if hooks.PreparedWithdrawalV2 {
							if !errors.Is(callbackErr, ErrRoadmapPreparedV2NoACK) || ack.SourceRevision != 0 || ack.Signature != ([64]byte{}) {
								return RoadmapACPCommitOutcome{}, errLiveLab
							}
						} else if callbackErr != nil || verifyACPCommitOutcome(ack, proof, [32]byte(a.acpRenewal.pin), a.acpRenewal.sourcePin) != nil {
							return RoadmapACPCommitOutcome{}, errLiveLab
						}
						if !hooks.ExpiryWithdrawalV2 {
							digest := successor
							if hooks.PreparedWithdrawalV2 {
								digest = prior
							}
							if e = before(confirmCtx, owner, digest); e != nil {
								return RoadmapACPCommitOutcome{}, e
							}
						}
						a.mu.Lock()
						lateProof = proof
						a.mu.Unlock()
						if _, e = a.revoke(time.Now(), fmt.Sprintf("%x", owner)); e != nil {
							return RoadmapACPCommitOutcome{}, e
						}
						if confirmCtx.Err() == nil || !sharedACPDenied(ctx, &copied) || hits.Load() != 2 {
							return RoadmapACPCommitOutcome{}, errLiveLab
						}
						// Deliver the exact valid but stale ACK after revoke.
						if hooks.PreparedWithdrawalV2 {
							return RoadmapACPCommitOutcome{}, callbackErr
						}
						return ack, nil
					}
				}
				return provider(confirmCtx, owner, prior, successor, generation, raw)
			}
		}
		rounds := max(1, int(hooks.CompactRoundsV3))
		retire := func() error {
			if compactDurable == nil || hooks.CompactRetirementV3 == nil {
				return errLiveLab
			}
			if !a.mu.TryLock() {
				return errLiveLab
			}
			a.mu.Unlock()
			if !a.gate.mu.TryLock() {
				return errLiveLab
			}
			a.gate.mu.Unlock()
			if e := compactDurable.retireAll(ctx, ids, target, a.gate.withdrawalSigner, hooks.RetentionV2.ExpectedHead, *hooks.CompactRetirementV3); e != nil {
				return fmt.Errorf("actual compact retirement: %w", e)
			}
			return nil
		}
		var between func() error
		var probe *[2][]byte
		if rounds == 4 {
			between = func() error {
				if e := compactDurable.complete(ctx, len(ids), 3, 0, hooks.VerifyCompactPromotionV3); e != nil {
					return e
				}
				return retire()
			}
			probe = &latestProbe
		}
		if err = exerciseSharedACPRenewals(ctx, a, server, clients, streams, bindings, target, *hooks, &expectedCommitOutcomes, between, probe); err != nil {
			return err
		}
		if gate.compactAdmissionV3 != nil {
			gate.mu.Lock()
			expected := uint64(len(ids) * rounds)
			var rejected uint64
			if hooks.CompactAdmissionFaultV3 {
				expected--
				rejected = 1
			}
			ok := gate.compactAdmissionV3.accepted == expected && gate.compactAdmissionV3.rejected == rejected
			gate.mu.Unlock()
			if !ok {
				return fmt.Errorf("mandatory V3 gate confirmation count: %w", errLiveLab)
			}
			// A second application stream after the original predecessor
			// expiry on the SAME established QUIC connection and channel.
			want := int32(0)
			for i, stream := range streams {
				if hooks.CompactAdmissionFaultV3 && i == target {
					continue
				}
				session, channel := stream.peer.config.SessionID, stream.channel.ChannelID()
				probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				raw, decision, e := compactV3ProbeCredit(probeCtx, stream.channel, 1)
				if e != nil || decision != 0 {
					cancel()
					return fmt.Errorf("V3 same-connection STREAM_OPEN: %w", errLiveLab)
				}
				if raw.StreamID() == stream.stream.StreamID() {
					cancel()
					return errLiveLab
				}
				_, e = fmt.Fprintf(raw, "GET / HTTP/1.1\r\nHost: %s\r\nX-NBSR-Lab-Request-ID: %032x\r\n\r\n", scope.service, 100+i)
				if e == nil {
					e = raw.Close()
				}
				if e != nil {
					cancel()
					return e
				}
				response, e := http.ReadResponse(bufio.NewReader(raw), nil)
				if e != nil {
					cancel()
					return e
				}
				data, e := io.ReadAll(io.LimitReader(response.Body, 3))
				response.Body.Close()
				cancel()
				if e != nil || response.StatusCode != http.StatusOK || string(data) != "V3" || stream.peer.config.SessionID != session || stream.channel.ChannelID() != channel {
					return errLiveLab
				}
				want++
			}
			if compactProbeHits.Load() != want || hits.Load() != 2 {
				return errLiveLab
			}
		}
		if compactDurable != nil {
			expectedRetirements := 0
			if rounds == 4 {
				expectedRetirements = 2
			}
			if e := compactDurable.complete(ctx, len(ids), rounds, expectedRetirements, hooks.VerifyCompactPromotionV3); e != nil {
				return e
			}
			if rounds == 3 && hooks.CompactRetirementV3 != nil {
				if e := retire(); e != nil {
					return e
				}
			}
		}
		if hooks.CompactEvidenceV3 && (int(compactCount.Load()+compactFailures.Load()) != len(ids)*rounds || (hooks.CompactPromotionFaultV3 != (compactFailures.Load() == 1))) {
			return fmt.Errorf("V3 actual evidence expectations incomplete: %w", errLiveLab)
		}
		if hooks.AnchorTimeoutV2 && !timeoutObserved.Load() {
			return fmt.Errorf("provider deadline was not observed: %w", errLiveLab)
		}
		if hooks.FailJournalTarget {
			for i, stream := range streams {
				var b [1]byte
				n, e := stream.body.Read(b[:])
				var reset *quic.StreamError
				if n != 0 || !errors.As(e, &reset) || !reset.Remote || !sharedACPDenied(ctx, clients[i]) {
					return fmt.Errorf("poisoned gateway stream not remotely reset: %w", errLiveLab)
				}
			}
			if hits.Load() != 2 {
				return errLiveLab
			}
			return nil
		}
		generation = uint64(rounds + 1)
		a.mu.Lock()
		snapshot.Revision = a.revision
		for i, id := range ids {
			if hooks.ExpectFailedTarget && i == target {
				continue
			}
			current := a.grants[fmt.Sprintf("%x", id)]
			if current == nil {
				a.mu.Unlock()
				return errLiveLab
			}
			bindings[i] = current.binding
		}
		a.mu.Unlock()
		close(advanced)
		for i, stream := range streams {
			if hooks.ExpectFailedTarget && i == target {
				continue
			}
			var middle [1]byte
			if _, err = io.ReadFull(stream.body, middle[:]); err != nil || middle[0] != 'M' {
				return errLiveLab
			}
		}
	}
	if hooks != nil && hooks.ExpectFailedTarget {
		// Applied candidate was not confirmed by the source. It must not be
		// delivered to the app or leave the target's original stream usable.
		var one [1]byte
		n, e := streams[target].body.Read(one[:])
		var reset *quic.StreamError
		if n != 0 || !errors.As(e, &reset) || !reset.Remote || !sharedACPDenied(ctx, clients[target]) || hits.Load() != 2 {
			return fmt.Errorf("failed ACP confirmation not fail-closed: %w", errLiveLab)
		}
		select {
		case <-stopped:
		case <-ctx.Done():
			return ctx.Err()
		}
		close(release)
		rest, e := io.ReadAll(streams[1-target].body)
		if e != nil || string(rest) != "Q" || hits.Load() != 2 {
			return errLiveLab
		}
		if hooks.ColdJournalPolicy != ([32]byte{}) {
			if e := verifyJoinedRenewalCheckpoint(a.gate, nil); e != nil {
				return e
			}
			if e := verifyJoinedCommitOutcomes(ctx, a, *hooks, expectedCommitOutcomes); e != nil {
				return e
			}
		}
		if hooks.RevokeDuringConfirmationV2 || hooks.AnchorFailureV2 {
			pin, e := a.gate.coldPin()
			if e != nil {
				return e
			}
			a.mu.Lock()
			expected := lateProof
			a.mu.Unlock()
			recovery := RoadmapACPWithdrawalV2RecoveryContext{Anchor: pin, Capacity: a.registry.capacity, Service: a.gate.routeScope().service, ReceiptDir: a.acpRenewal.withdrawalV2Dir, FloorDir: a.gate.floor, CheckpointDir: a.gate.cold.dir}
			if _, e = ReadRoadmapACPWithdrawalV2(recovery, expected, [32]byte(receiptKey)); e != nil {
				return e
			}
			if e = hooks.ConfirmWithdrawalV2(ctx, recovery); e != nil {
				return e
			}
		}
		return nil
	}
	pin := bindings[target]
	intent := withdrawalLabIntent{Installation: gate.installation, Challenge: randomFixtureID(), Device: sha256.Sum256(pin.Leaf), Digest: pin.Digest, ACPDevice: ids[target], Generation: generation, Revision: snapshot.Revision}
	bad := intent
	bad.ACPDevice = ids[1-target]
	if gate.checkWithdrawal(bad) == nil {
		return errLiveLab
	}
	if err = before(ctx, ids[target], pin.Digest); err != nil {
		return err
	}
	var receipt withdrawalLabReceipt
	if a != nil {
		receipt, err = a.revokeWithReceipt(time.Now(), fmt.Sprintf("%x", ids[target]), intent)
	} else {
		if err = gate.checkWithdrawal(intent); err != nil {
			return err
		}
		defer gate.abandonWithdrawal(intent)
		snapshot.Revision++
		snapshot.Routes = []liveBinding{bindings[1-target]}
		if err = apply(snapshot); err != nil {
			return err
		}
		receipt, err = gate.signAppliedWithdrawal(intent)
	}
	if err != nil || verifyWithdrawalLabReceipt(receipt, intent, receiptKey) != nil {
		return errLiveLab
	}
	if err = confirmed(ctx, intent.ACPDevice, intent.Digest); err != nil {
		return err
	}
	var buf [1]byte
	n, err := streams[target].body.Read(buf[:])
	var reset *quic.StreamError
	if n != 0 || !errors.As(err, &reset) || !reset.Remote {
		return fmt.Errorf("target not remotely reset: %w", errLiveLab)
	}
	if !sharedACPDenied(ctx, clients[target]) || hits.Load() != 2 {
		return errLiveLab
	}
	if hooks != nil && hooks.CompactRoundsV3 == 4 {
		wire := latestProbe[target]
		if len(wire) == 0 || sha256.Sum256(wire) != pin.Digest || time.Now().Unix() >= pin.Expires {
			return errLiveLab
		}
		copied := *clients[target]
		client := *copied.client
		endpoint := *client.Transport
		endpoint.policy.digest = pin.Digest
		endpoint.wire = wire
		client.Transport = &endpoint
		copied.client = &client
		if !sharedACPDenied(ctx, &copied) || hits.Load() != 2 {
			return fmt.Errorf("latest still-unexpired target grant not explicitly denied: %w", errLiveLab)
		}
	}
	select {
	case <-stopped:
	case <-ctx.Done():
		return ctx.Err()
	}
	close(release)
	rest, err := io.ReadAll(streams[1-target].body)
	if err != nil || string(rest) != "Q" || hits.Load() != 2 {
		return errLiveLab
	}
	if hooks != nil && hooks.ColdJournalPolicy != ([32]byte{}) {
		if e := verifyJoinedRenewalCheckpoint(a.gate, nil); e != nil {
			return e
		}
		if e := verifyJoinedCommitOutcomes(ctx, a, *hooks, expectedCommitOutcomes); e != nil {
			return e
		}
	}
	if cold != nil {
		oldGateway := gateway
		if err = oldGateway.close(); err != nil {
			return err
		}
		gateway = nil
		return exerciseRoadmapACPColdRestart(ctx, gate, server, issuer, operator, oldGateway, netip.MustParseAddrPort(origin.Listener.Addr().String()), clients, bindings, snapshot, target, &hits, *cold)
	}
	return nil
}

func sharedACPDenied(ctx context.Context, c *liveClientFixture) bool {
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	endpoint := *c.client.Transport
	endpoint.policy.now = uint64(time.Now().Unix())
	peer, _, err := endpoint.dial(probe)
	if peer != nil {
		_ = peer.Close()
	}
	var tlsError *quic.TransportError
	if !errors.As(err, &tlsError) || !tlsError.Remote || probe.Err() != nil {
		return false
	}
	switch uint64(tlsError.ErrorCode) {
	case 0x12a, 0x12b, 0x12c, 0x12d, 0x12e, 0x130, 0x174:
		return true
	}
	return false
}

func exerciseSharedACPRenewals(ctx context.Context, a *splitMultiAuthority, server tls.Certificate, clients []*liveClientFixture, streams []*splitMultiActiveStream, bindings []liveBinding, target int, hooks RoadmapACPRenewalHooks, expectedOutcomes *[]RoadmapACPCommitRecovered, between func() error, latestProbe *[2][]byte) error {
	roots := x509.NewCertPool()
	for _, c := range clients {
		roots.AddCert(c.tls.Leaf)
	}
	control := httptest.NewUnstartedServer(a.renewalHTTP())
	control.EnableHTTP2 = true
	control.TLS = &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, SessionTicketsDisabled: true}
	control.StartTLS()
	defer control.Close()
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(server.Leaf)
	scope := a.gate.routeScope()
	var predecessorUntil int64
	var expectedHistory []acpSuccessorDecision
	rounds := max(1, int(hooks.CompactRoundsV3))
	for round := 0; round < rounds; round++ {
		for i, c := range clients {
			original := streams[i]
			pin := bindings[i]
			if round > 0 {
				a.mu.Lock()
				g := a.grants[fmt.Sprintf("%x", *pin.ACPOwner)]
				if g == nil {
					a.mu.Unlock()
					return errLiveLab
				}
				pin = g.binding
				a.mu.Unlock()
			}
			predecessorUntil = max(predecessorUntil, pin.Expires)
			session, channel, stream := original.peer.config.SessionID, original.channel.ChannelID(), original.stream.StreamID()
			exporter, e := original.peer.client.ExportKeyingMaterial(renewalLabBindingContext(a.registry.installation, session, channel, bindings[i].Digest))
			if e != nil || len(exporter) != 32 {
				return errLiveLab
			}
			binding := sha256.Sum256(exporter)
			clear(exporter)
			req := renewalLabRequest{Installation: a.registry.installation, Device: sha256.Sum256(pin.Leaf), Proof: pin.Proof, Binding: binding, Service: scope.service, Session: session, Channel: channel, Previous: pin.Digest, Request: randomFixtureID(), Generation: uint64(round + 1), Seconds: 15}
			if rounds >= 3 {
				req.Seconds = uint64(11 + 3*round)
				if round == 2 {
					req.Seconds = 22
				} else if round == 3 {
					req.Seconds = 18
				}
			}
			signed, e := signRenewalLabRequest(req, c.proof)
			if e != nil {
				return e
			}
			// The owned client obtains an exact ACP candidate through HTTP/2;
			// durable prepare happens at the source before this returns. No
			// gateway global mutex is held across the ACP network call.
			wire, e := hooks.Issue(ctx, *pin.ACPOwner, pin.Digest, req.Generation, uint64(time.Now().Unix())+req.Seconds)
			if e != nil {
				return e
			}
			candidate, e := verifyACPCandidate(wire, a.acpRenewal.issuer, scope, a.acpRenewal.policy, pin.Proof, time.Now())
			if e != nil {
				return e
			}
			a.mu.Lock()
			expected := acpSuccessorDecision{Request: req, Owner: *pin.ACPOwner, Successor: candidate.Digest, Generation: req.Generation + 1, Revision: a.revision + 1, IssuedAt: candidate.NotBefore, Deadline: int64(candidate.ExpiresAt)}
			expectedHistory = append(expectedHistory, expected)
			a.acpRenewal.candidates[*pin.ACPOwner] = acpRenewalCandidate{request: req, wire: append([]byte(nil), wire...)}
			commitDir := a.acpRenewal.commitDir
			retentionDir := a.acpRenewal.retentionDirV2
			if hooks.AnchorStoreFailureV2 && i == target {
				a.acpRenewal.retentionDirV2 = filepath.Join(retentionDir, "absent")
			}
			if hooks.FailCommitTarget && i == target {
				a.acpRenewal.commitDir = filepath.Join(commitDir, "absent")
			}
			if hooks.FailJournalTarget && i == target {
				a.gate.mu.Lock()
				if a.gate.cold == nil || !a.gate.cold.renewable {
					a.gate.mu.Unlock()
					a.mu.Unlock()
					return errLiveLab
				}
				a.gate.cold.dir = filepath.Join(a.gate.cold.dir, "absent")
				a.gate.mu.Unlock()
			}
			a.mu.Unlock()
			var probeWire []byte
			if hooks.AnchorFailureV2 && i == target {
				probeWire = bytes.Clone(wire)
				defer clear(probeWire)
			}
			clear(wire)
			tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverRoots, ServerName: scope.destinationEdge, Certificates: []tls.Certificate{c.tls}, MinVersion: tls.VersionTLS13}, ForceAttemptHTTP2: true}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr}
			payload, e := json.Marshal(signed)
			if e != nil {
				return e
			}
			post, e := http.NewRequestWithContext(ctx, http.MethodPost, control.URL+"/reauthorize", bytes.NewReader(payload))
			if e != nil {
				return e
			}
			response, e := client.Do(post)
			if e != nil {
				return e
			}
			raw, e := io.ReadAll(io.LimitReader(response.Body, renewalLabMaxBody+1))
			response.Body.Close()
			if hooks.AnchorStoreFailureV2 && i == target {
				a.mu.Lock()
				a.acpRenewal.retentionDirV2 = retentionDir
				a.mu.Unlock()
			}
			if hooks.FailCommitTarget && i == target {
				a.mu.Lock()
				a.acpRenewal.commitDir = commitDir
				a.mu.Unlock()
			}
			if e != nil || response.ProtoMajor != 2 || response.TLS == nil || response.TLS.Version != tls.VersionTLS13 || response.TLS.DidResume {
				return errLiveLab
			}
			if hooks.FailJournalTarget && i == target {
				if response.StatusCode != http.StatusForbidden {
					return errLiveLab
				}
				a.mu.Lock()
				empty := len(a.renewal.leases) == 0 && len(a.grants) == 0 && len(a.capabilities) == 0 && !a.acpRenewal.savedWithdrawals[*pin.ACPOwner]
				a.mu.Unlock()
				if !empty || !a.gate.coldPoisoned() {
					return errLiveLab
				}
				if _, e := a.gate.coldPin(); e == nil {
					return errLiveLab
				}
				return nil
			}
			if hooks.ExpectFailedTarget && i == target {
				if hooks.CompactAdmissionFaultV3 {
					// Fresh credit on the same original QUIC connection is
					// explicitly denied after the V3 gate rejects the signed
					// stale reservation. No bytes are sent to the origin.
					probeCtx, cancel := context.WithTimeout(ctx, time.Second)
					stream, decision, e := compactV3ProbeCredit(probeCtx, original.channel, 1)
					if e == nil {
						_ = stream.Close()
					}
					cancel()
					if e != nil || decision != 1 {
						return fmt.Errorf("V3 revoked STREAM_OPEN not explicitly denied: %w", errLiveLab)
					}
				}
				if response.StatusCode != http.StatusForbidden {
					return fmt.Errorf("failed confirmation returned successor: %w", errLiveLab)
				}
				a.mu.Lock()
				label := fmt.Sprintf("%x", *pin.ACPOwner)
				gone := a.grants[label] == nil && a.renewal.leases[label] == nil
				saved := a.acpRenewal.savedWithdrawals[*pin.ACPOwner]
				a.mu.Unlock()
				var deniedOutcome RoadmapACPCommitRecovered
				if hooks.CompactAdmissionFaultV3 {
					// Source ACK is genuine and durably retained as an ordering
					// barrier; candidate still denied by mandatory V3 gate.
					current, e := a.gate.coldPin()
					if e != nil {
						return e
					}
					recovery := RoadmapACPCommitRecoveryContext{Anchor: current, SourcePin: hooks.SourceCommitPin, Capacity: a.registry.capacity, Service: scope.service, CheckpointDir: a.gate.cold.dir, FloorDir: a.gate.floor, OutcomeDir: a.acpRenewal.commitDir}
					rows, e := VerifyRoadmapACPCommitRecovery(recovery)
					if e != nil {
						return e
					}
					for _, r := range rows {
						if r.Decision == expected {
							deniedOutcome = r
						}
					}
					if deniedOutcome.SourceRevision == 0 {
						return errLiveLab
					}
				} else if _, e := os.Lstat(acpCommitPath(a.acpRenewal.commitDir, expected.Revision)); !errors.Is(e, os.ErrNotExist) {
					return errLiveLab
				}
				if hooks.RevokeDuringConfirmationV2 || hooks.AnchorFailureV2 {
					if hooks.AnchorFailureV2 {
						if _, e := os.Lstat(acpCommitPath(a.acpRenewal.retentionDirV2, expected.Revision)); (!hooks.CompactAdmissionFaultV3 && !errors.Is(e, os.ErrNotExist)) || (hooks.CompactAdmissionFaultV3 && e != nil) {
							return errLiveLab
						}
						// The exact provisional artifact is denied again AFTER
						// gateway proof rejection, not only before verification.
						copied := *c
						client := *copied.client
						endpoint := *client.Transport
						endpoint.policy.digest = candidate.Digest
						endpoint.wire = probeWire
						client.Transport = &endpoint
						copied.client = &client
						if !sharedACPDenied(ctx, &copied) {
							return errLiveLab
						}
					}
					if !gone || saved {
						return errLiveLab
					}
					retry, e := http.NewRequestWithContext(ctx, http.MethodPost, control.URL+"/reauthorize", bytes.NewReader(payload))
					if e != nil {
						return e
					}
					replay, e := client.Do(retry)
					if e != nil {
						return e
					}
					replay.Body.Close()
					if replay.StatusCode != http.StatusForbidden {
						return errLiveLab
					}
					if hooks.CompactAdmissionFaultV3 {
						*expectedOutcomes = append(*expectedOutcomes, deniedOutcome)
					} else {
						*expectedOutcomes = append(*expectedOutcomes, RoadmapACPCommitRecovered{Decision: expected})
					}
					continue
				}
				if !saved {
					return errLiveLab
				}
				receipt, e := readACPLineageWithdrawal(a.acpRenewal.withdrawalDir, a.gate.floor, expected, a.acpRenewal.pin)
				if e != nil {
					return fmt.Errorf("missing or invalid complete lineage withdrawal receipt: %w", errLiveLab)
				}
				for _, wrong := range []acpSuccessorDecision{func() acpSuccessorDecision { d := expected; d.Owner[0] ^= 1; return d }(), func() acpSuccessorDecision { d := expected; d.Successor[0] ^= 1; return d }(), func() acpSuccessorDecision { d := expected; d.Request.Previous[0] ^= 1; return d }(), func() acpSuccessorDecision { d := expected; d.Generation++; return d }(), func() acpSuccessorDecision { d := expected; d.Request.Request[0] ^= 1; return d }()} {
					if verifyACPLineageWithdrawal(receipt, wrong, a.acpRenewal.pin) == nil {
						return errLiveLab
					}
				}
				bad := receipt
				bad.Signature[0] ^= 1
				if verifyACPLineageWithdrawal(bad, expected, a.acpRenewal.pin) == nil ||
					verifyACPLineageWithdrawal(receipt, expected, a.operator.Public().(ed25519.PublicKey)) == nil {
					return errLiveLab
				}
				if _, e := a.gate.signAppliedACPLineageWithdrawal(expected); e == nil {
					return errLiveLab
				}
				// A duplicate write or missing receipt storage must not become
				// another acknowledgement. Reopen the persisted receipt instead.
				if persistACPLineageWithdrawal(a.acpRenewal.withdrawalDir, receipt, a.registry.capacity) == nil ||
					persistACPLineageWithdrawal(filepath.Join(a.acpRenewal.withdrawalDir, "absent"), receipt, a.registry.capacity) == nil {
					return errLiveLab
				}
				reopened, e := readACPLineageWithdrawal(a.acpRenewal.withdrawalDir, a.gate.floor, expected, a.acpRenewal.pin)
				if e != nil || reopened != receipt {
					return errLiveLab
				}
				if _, e := readACPLineageWithdrawal(a.acpRenewal.withdrawalDir, a.gate.floor, expected, a.operator.Public().(ed25519.PublicKey)); e == nil {
					return errLiveLab
				}

				if hooks.VerifyRecovery != nil {
					a.gate.mu.Lock()
					recovery := RoadmapACPRecoveryContext{Decision: expected, Pin: [32]byte(a.acpRenewal.pin), FloorRevision: a.gate.revision, FloorChecksum: a.gate.checksum, ReceiptDir: a.acpRenewal.withdrawalDir, FloorDir: a.gate.floor}
					a.gate.mu.Unlock()
					// A fresh process checks exact pinned data, not a receipt's own key.
					// It takes no authority lock while doing local disk checks.
					if e := hooks.VerifyRecovery(ctx, recovery); e != nil {
						return e
					}
				}
				if hooks.WithdrawalConfirmed != nil {
					if hooks.VerifyRecovery == nil {
						return errLiveLab
					}
					if e := hooks.WithdrawalConfirmed(ctx, expected.Owner, expected.Request.Previous, expected.Successor, expected.Request.Generation); e != nil {
						return e
					}
				}

				if !gone {
					return errLiveLab
				}
				*expectedOutcomes = append(*expectedOutcomes, RoadmapACPCommitRecovered{Decision: expected})
				continue
			}
			if response.StatusCode != 200 {
				return fmt.Errorf("ACP renewal response %d: %w", response.StatusCode, errLiveLab)
			}
			receipt, e := verifyACPRenewalReceipt(raw, req, *pin.ACPOwner, a.acpRenewal.pin, a.acpRenewal.issuer, scope, a.acpRenewal.policy, time.Now())
			if e != nil || receipt.Body.Deadline <= pin.Expires {
				return errLiveLab
			}
			proof, e := VerifyRoadmapACPCommitReceipt(raw, [32]byte(a.acpRenewal.pin), expected.Owner, expected.Request.Previous, expected.Successor, expected.Request.Generation, sha256.Sum256(req.Proof[:]), uint64(time.Now().Unix()))
			if e != nil {
				return e
			}
			ack, e := readACPCommitOutcome(a.acpRenewal.commitDir, a.gate.floor, proof, [32]byte(a.acpRenewal.pin), a.acpRenewal.sourcePin)
			if e != nil || ack.SourceRevision == 0 {
				return errLiveLab
			}
			if hooks.RetentionV2 != nil {
				if _, _, e = readACPRetentionRecordV2(a.acpRenewal.retentionDirV2, a.gate.floor, ack, proof, [32]byte(a.acpRenewal.pin), hooks.RetentionV2.Config, RoadmapACPRetentionClockFloorV2{}); e != nil {
					return e
				}
			}
			*expectedOutcomes = append(*expectedOutcomes, RoadmapACPCommitRecovered{Decision: expected, SourceRevision: ack.SourceRevision, ReceiptDigest: proof.ReceiptDigest, CheckpointDigest: *proof.Body.ACP.Checkpoint})

			if _, e = verifyACPRenewalReceipt(raw, req, *pin.ACPOwner, a.operator.Public().(ed25519.PublicKey), a.acpRenewal.issuer, scope, a.acpRenewal.policy, time.Now()); e == nil {
				return errLiveLab
			}
			if _, e = a.gate.signAppliedACPSuccessor(receipt.Body, receipt.Grant); e == nil {
				return fmt.Errorf("gateway re-signed a consumed ACP successor decision: %w", errLiveLab)
			}
			forged := receipt.Body
			forged.Request.Request = randomFixtureID()
			if _, e = a.gate.signAppliedACPSuccessor(forged, receipt.Grant); e == nil {
				return fmt.Errorf("gateway signed unprepared ACP renewal challenge: %w", errLiveLab)
			}
			wrongOwner := *pin.ACPOwner
			wrongOwner[0] ^= 1
			if _, e = verifyACPRenewalReceipt(raw, req, wrongOwner, a.acpRenewal.pin, a.acpRenewal.issuer, scope, a.acpRenewal.policy, time.Now()); e == nil {
				return errLiveLab
			}
			retry, e := http.NewRequestWithContext(ctx, http.MethodPost, control.URL+"/reauthorize", bytes.NewReader(payload))
			if e != nil {
				return e
			}
			retryResponse, e := client.Do(retry)
			if e != nil {
				return e
			}
			retryRaw, e := io.ReadAll(io.LimitReader(retryResponse.Body, renewalLabMaxBody+1))
			retryResponse.Body.Close()
			if e != nil || retryResponse.StatusCode != 200 || !bytes.Equal(retryRaw, raw) {
				return errLiveLab
			}
			if original.peer.config.SessionID != session || original.channel.ChannelID() != channel || original.stream.StreamID() != stream {
				return errLiveLab
			}
			if latestProbe != nil && round == 3 {
				(*latestProbe)[i] = bytes.Clone(receipt.Grant)
			}
		}
		if round == 2 && rounds == 4 {
			timer := time.NewTimer(max(time.Until(time.Unix(predecessorUntil, 0).Add(100*time.Millisecond)), 0))
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			}
			if between == nil {
				return errLiveLab
			}
			if e := between(); e != nil {
				return fmt.Errorf("between third and fourth renewal: %w", e)
			}
		}
	}
	if hooks.ColdJournalPolicy != ([32]byte{}) {
		if e := verifyJoinedRenewalCheckpoint(a.gate, expectedHistory); e != nil {
			return e
		}
	}
	timer := time.NewTimer(max(time.Until(time.Unix(predecessorUntil, 0).Add(100*time.Millisecond)), 0))
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Only public independently expected context crosses the child verifier
// boundary. No raw grant, private key, or live gate/ledger object is passed.
func verifyJoinedCommitOutcomes(ctx context.Context, a *splitMultiAuthority, hooks RoadmapACPRenewalHooks, expected []RoadmapACPCommitRecovered) error {
	pin, e := a.gate.coldPin()
	if e != nil {
		return e
	}
	r := RoadmapACPCommitRecoveryContext{Anchor: pin, SourcePin: hooks.SourceCommitPin, Capacity: a.registry.capacity, Service: a.gate.routeScope().service, CheckpointDir: a.gate.cold.dir, FloorDir: a.gate.floor, OutcomeDir: a.acpRenewal.commitDir}
	if hooks.VerifyCommitRecovery == nil {
		return errLiveLab
	}
	if e := hooks.VerifyCommitRecovery(ctx, r, expected); e != nil {
		return e
	}
	if hooks.VerifyRetentionRecoveryV2 != nil {
		return hooks.VerifyRetentionRecoveryV2(ctx, r, a.acpRenewal.retentionDirV2)
	}
	return nil
}

// A separate credit on the existing single-epoch renewable lab channel.
// The standard OpenFixtureStream helper only accepts stream ID 4.
func compactV3ProbeCredit(ctx context.Context, c *ServiceChannel, slot uint64) (ApplicationStream, byte, error) {
	raw, e := c.OpenApplication(ctx)
	if e != nil {
		return nil, 0, e
	}
	pre, e := streamcredit.EncodePreface(c.ChannelID(), 1, 1, slot, uint64(raw.StreamID()))
	if e != nil {
		return nil, 0, e
	}
	if _, e = raw.Write(pre); e != nil {
		return nil, 0, e
	}
	var decision [1]byte
	if _, e = io.ReadFull(raw, decision[:]); e != nil {
		return nil, 0, e
	}
	return raw, decision[0], nil
}
