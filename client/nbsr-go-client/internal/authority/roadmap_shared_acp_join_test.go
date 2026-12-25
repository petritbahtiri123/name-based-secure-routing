//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	goruntime "runtime"
	"sync"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func TestRoadmapSharedACPGrantSelectiveWithdrawal(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, false, false, false)
}

func TestRoadmapSharedACPRenewalSelectiveWithdrawal(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false)
}

func TestRetentionV2OutsideConfirmation(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true)
}

func TestRetentionV2LateConfirmationWithdrawal(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, true)
}

func TestRetentionV2PreparedWithdrawal(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, true, true)
}
func TestRetentionV2PreparedExpiry(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, true, true, true)
}
func TestRetentionV2CommittedExpiry(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, true, false, true)
}
func TestRetentionV2GatewayAnchorActivation(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, false, false, false, true)
}
func TestRetentionV2GatewayAnchorStoreUnavailable(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, true, false, true, true, true, true)
}
func TestRetentionV2GatewayAnchorProviderTimeout(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, true, false, true, true, true, false, true)
}
func TestCompactV3ActualPromotionProviderFailure(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, true, false, true, true, true, false, false, true, true, true)
}
func TestCompactV3ActualDurablePromotion(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, false, false, false, true, false, false, false, true, true)
}
func TestCompactV3ActualAnchorReadbackConfirmation(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, false, false, false, true, false, false, false, true, true, false, false, false, false, false, true)
}
func TestCompactV3ActualMandatoryAdmission(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, false, false, false, true, false, false, false, true, true, false, false, false, false, false, true, false, true, false)
}
func TestCompactV3ActualStaleAdmissionDenial(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, true, false, true, true, true, false, false, true, true, false, false, false, false, false, true, false, true, true)
}
func TestCompactV3ActualThreePromotions(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, false, false, false, true, false, false, false, true, true, false, true)
}
func TestCompactV3ActualAtomicRetirement(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, false, false, false, true, false, false, false, true, true, false, true, true)
}
func TestCompactV3ActualFourthAfterRetirement(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, false, false, false, true, false, false, false, true, true, false, true, true, true)
}
func TestCompactV3ActualUnifiedSourceCAS(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, false, false, false, true, false, false, false, true, true, false, true, true, true, false, true, true)
}
func TestCompactV3ActualUnifiedAdmission(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, false, false, false, true, false, false, false, true, true, false, true, true, true, false, true, true, true, false)
}
func TestCompactV3ActualLostRetirementConfirmation(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, false, false, false, true, false, false, false, true, true, false, true, true, false, true)
}
func TestCompactV3ActualACPEvidence(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, false, false, false, true, false, false, false, true)
}
func TestRetentionV2GatewayAnchorRejectsBadProof(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, false, true, true, false, true, true, true)
}
func TestRoadmapSharedACPRenewalMissingSourceConfirmation(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, true, false)
}

func TestRoadmapSharedACPRenewalRevokeDuringApply(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, true, true)
}

func TestRoadmapSharedACPRenewalCheckpointFailure(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, true)
}
func TestRoadmapSharedACPCommitStorageFailure(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, true)
}
func TestRoadmapSharedACPColdRestartFreshGrant(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, false, false, false, true)
}
func TestAuthorityV3ActualJoinedACP(t *testing.T) {
	flags := make([]bool, 24)
	flags[23] = true
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, flags...)
}
func TestAuthorityV3ActualACPStream64Wide30(t *testing.T) {
	// Resource-heavy functional acceptance is never run by the ordinary
	// tagged suite or quick CI; run explicitly on a checked isolated host.
	if goruntime.GOOS != "linux" || os.Getenv("NBSR_TEST_STREAM64_WIDE30") != "1" {
		t.Skip("requires explicit Linux loopback lab resource opt-in")
	}

	flags := make([]bool, 29)
	flags[23], flags[27], flags[28] = true, true, true
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, flags...)
}
func TestAuthorityV3ActualACPRefillWrongControl(t *testing.T) {
	flags := make([]bool, 32)
	flags[23], flags[28], flags[29], flags[31] = true, true, true, true
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, flags...)
}
func TestAuthorityV3ActualACPRefillLostGrant(t *testing.T) {
	flags := make([]bool, 31)
	flags[23], flags[28], flags[29], flags[30] = true, true, true, true
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, flags...)
}
func TestAuthorityV3ActualACPRefill(t *testing.T) {
	flags := make([]bool, 30)
	flags[23], flags[28], flags[29] = true, true, true
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, flags...)
}
func TestAuthorityV3ActualACPStream64(t *testing.T) {
	flags := make([]bool, 29)
	flags[23], flags[28] = true, true
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, flags...)
}
func TestAuthorityV3ActualACPWide30(t *testing.T) {
	flags := make([]bool, 28)
	flags[23], flags[27] = true, true
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, flags...)
}
func TestAuthorityV3ActualACPBeyond256(t *testing.T) {
	flags := make([]bool, 25)
	flags[23], flags[24] = true, true
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, flags...)
}
func TestAuthorityV3ActualACPPreparedMissingACK(t *testing.T) {
	flags := make([]bool, 27)
	flags[23], flags[25] = true, true
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, flags...)
}
func TestAuthorityV3ActualACPCommittedLateACK(t *testing.T) {
	flags := make([]bool, 27)
	flags[23], flags[26] = true, true
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, flags...)
}
func TestAuthorityV3ActualACPCommissioned(t *testing.T) {
	flags := make([]bool, 35)
	flags[23], flags[34] = true, true
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, flags...)
}

func TestAuthorityV3Elapsed8h(t *testing.T) {
	if os.Getenv("NBSR_TEST_ELAPSED_8H") != "1" {
		t.Skip("explicit isolated elapsed fixture only")
	}
	flags := make([]bool, 34)
	flags[23], flags[32], flags[33] = true, true, true
	started := time.Now()
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, flags...)
	if time.Since(started) < 28799*time.Second {
		t.Fatal("not actual elapsed 8h")
	}
}

func TestAuthorityV3ElapsedPreflight(t *testing.T) {
	flags := make([]bool, 33)
	flags[23], flags[32] = true, true
	started := time.Now()
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, flags...)
	if time.Since(started) < 178*time.Second {
		t.Fatal("did not exercise actual elapsed entitlement")
	}
}

func testRoadmapSharedACPGrantSelectiveWithdrawal(t *testing.T, renewable, failConfirmation, revokeDuring bool, cold ...bool) {
	coldMode := len(cold) > 0 && cold[0]
	journalFault := len(cold) > 1 && cold[1]
	commitFault := len(cold) > 2 && cold[2]
	retentionGate := len(cold) > 3 && cold[3]
	outsideV2 := len(cold) > 4 && cold[4]
	lateV2 := len(cold) > 5 && cold[5]
	preparedV2 := len(cold) > 6 && cold[6]
	expiryV2 := len(cold) > 7 && cold[7]
	gatewayAnchorV2 := len(cold) > 8 && cold[8]
	gatewayAnchorFault := len(cold) > 9 && cold[9]
	gatewayAnchorStoreFault := len(cold) > 10 && cold[10]
	gatewayAnchorTimeout := len(cold) > 11 && cold[11]
	compactEvidenceV3 := len(cold) > 12 && cold[12]
	compactPromotionV3 := len(cold) > 13 && cold[13]
	compactPromotionFaultV3 := len(cold) > 14 && cold[14]
	compactThreeV3 := len(cold) > 15 && cold[15]
	compactRetireV3 := len(cold) > 16 && cold[16]
	compactFourthV3 := len(cold) > 17 && cold[17]
	compactLostConfirmV3 := len(cold) > 18 && cold[18]
	compactReadbackConfirmV3 := len(cold) > 19 && cold[19]
	compactUnifiedV3 := len(cold) > 20 && cold[20]
	compactAdmissionV3 := len(cold) > 21 && cold[21]
	compactAdmissionFaultV3 := len(cold) > 22 && cold[22]
	independentV3 := len(cold) > 23 && cold[23]
	independentScale := len(cold) > 24 && cold[24]
	independentWide := len(cold) > 27 && cold[27]
	independentStream64 := len(cold) > 28 && cold[28]
	independentRefill := len(cold) > 29 && cold[29]
	independentRefillLoss := len(cold) > 30 && cold[30]
	independentRefillBad := len(cold) > 31 && cold[31]
	endurance := len(cold) > 32 && cold[32]
	independentCommissioned := len(cold) > 34 && cold[34]
	elapsedSeconds, shortTTL := uint64(90), uint64(30)
	if len(cold) > 33 && cold[33] {
		elapsedSeconds, shortTTL = 28800, 180
	}
	credentialLifetime := uint64(600)
	if endurance {
		credentialLifetime = elapsedSeconds + 600
	}
	ownerCount := 2
	if independentWide {
		ownerCount = 30
	}
	independentFailure := uint8(0)
	if len(cold) > 25 && cold[25] {
		independentFailure = 1
	}
	if len(cold) > 26 && cold[26] {
		independentFailure = 2
	}
	rounds := uint64(1)
	if independentScale {
		rounds = 65
	}
	committedFault := commitFault || retentionGate
	t.Helper()
	for _, target := range []int{0, 1} {
		if endurance && elapsedSeconds == 28800 && target != 0 {
			continue
		}
		t.Run([]string{"first", "second"}[target], func(t *testing.T) {
			isTarget := func(i int) bool {
				return i == target || (independentWide && (i == (target+10)%ownerCount || i == (target+20)%ownerCount))
			}
			root := idempotencyTestRoot(t)
			var protectedHooks wirepeer.RoadmapACPRenewalHooks
			var expiryV2At uint64
			if failConfirmation && os.Getenv("NBSR_TEST_PROTECTED_ACP_RECEIPT") == "1" {
				if configureRoadmapProtectedReceipt == nil {
					t.Fatal("protected receipt role is not supported on this host")
				}
				setupCtx, stop := context.WithTimeout(t.Context(), 25*time.Second)
				protectedHooks.VerifyRecovery = exerciseRoadmapReceiptRecoveryProcess
				e := configureRoadmapProtectedReceipt(t, setupCtx, root, &protectedHooks)
				stop()
				if e != nil {
					t.Fatal(e)
				}
			}
			// Provisioning/negative key checks happen before the seven-second
			// grant clock starts, never by increasing the grant duration.
			budget := 20 * time.Second
			if compactThreeV3 {
				budget = 30 * time.Second
			}
			if compactFourthV3 || independentV3 {
				budget = 40 * time.Second
			}
			if independentScale || independentWide {
				budget = 150 * time.Second
			}
			if endurance {
				budget = time.Duration(elapsedSeconds+120) * time.Second
			}
			ctx, cancel := context.WithTimeout(t.Context(), budget)
			defer cancel()
			now := uint64(time.Now().Unix())
			issuerPub, issuer, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(issuer)
			pin, anchor, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(anchor)
			signers := make([]identity.Signer, ownerCount)
			requests := make([]AcquireRequest, ownerCount)
			pubs := make([][32]byte, ownerCount)
			ids := make([][32]byte, ownerCount)
			for i := range requests {
				signers[i], pubs[i], _ = mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, byte(0x81+i), 4)
				req := validACPRequest(signers[i].KeyRef())
				req.Device.ID = bytes32ForSeed(byte(0x81 + i))
				req.Device.CredentialGeneration = req.Device.SigningKey.Generation
				req.Device.CredentialNotBefore, req.Device.CredentialExpiresAt = now-60, now+credentialLifetime
				req.Key.DeviceID, req.Key.DeviceGeneration = req.Device.ID, req.Device.CredentialGeneration
				req.Key.ServiceDigest = sha256.Sum256([]byte("service.internal"))
				req.Intent.TargetEdges = []string{"edge-b"}
				req.Key.TargetEdgeSetDigest = targetEdgeSetDigest(req.Intent.TargetEdges)
				req.Intent.ExpiresAt, req.DeadlineUnix = now+90, now+30
				if renewable || coldMode {
					req.Intent.ExpiresAt = now + 7
				}
				if _, err = rand.Read(req.Intent.RouteID[:]); err != nil {
					t.Fatal(err)
				}
				if _, err = rand.Read(req.Intent.LeaseID[:]); err != nil {
					t.Fatal(err)
				}
				req.Workload.CredentialExpiresAt, req.Workload.PolicyExpiresAt = now+credentialLifetime, now+credentialLifetime
				req.RequestID[0] = byte(i + 1)
				requests[i], ids[i] = req, req.Device.ID
			}
			route := cloneACPRequest(requests[0])
			route.Device = identity.DeviceIdentity{}
			route.Key.DeviceID, route.Key.DeviceGeneration = [32]byte{}, 0
			var sourceSigner crypto.Signer = anchor
			var protectedSource *commissionedSourceOpaqueSigner
			if independentCommissioned {
				protectedSource = &commissionedSourceOpaqueSigner{Signer: anchor}
				sourceSigner = protectedSource
			}
			store, state, err := provisionDesktopMultiPolicyStore(ctx, filepath.Join(root, "state"), filepath.Join(root, "anchor"), route, [32]byte(pin), sourceSigner, now)
			if err != nil {
				t.Fatal(err)
			}
			for i, req := range requests {
				state, err = store.enroll(ctx, state.Revision, now, req.Device, pubs[i])
				if err != nil {
					t.Fatal(err)
				}

			}
			var mu sync.Mutex
			issued := make(map[[32]byte][32]byte, 2)
			type firstIssueEvidence struct {
				Request VerifiedACPRequest
				Wire    []byte
			}
			firstIssued := make(map[[32]byte]firstIssueEvidence, 2)

			prepared := make(map[[32]byte][32]byte, 2)
			renewWires := make(map[[32]byte][]byte, 2)
			lastRenew := make([]RenewRequest, ownerCount)
			var recoveredOwner, recoveredPrior, recoveredSuccessor [32]byte
			var recoveredGeneration uint64
			var recoveredIssuedAt, recoveredDeadline uint64
			var recoveredReceipt wirepeer.RoadmapACPLineageWithdrawalReceipt
			var recoveredGatewayPin [32]byte
			withdrawalOutcomeDir := filepath.Join(root, "source-withdrawals")
			var latestCommitRecovery wirepeer.RoadmapACPCommitRecoveryContext
			var sourceWithdrawalExpected wirepeer.RoadmapACPWithdrawalExpectation
			var recoveredReceiptDir string
			verifyCurrentWithdrawal := func(ctx context.Context, head AuthorityGeneration) error {
				return exerciseRoadmapWithdrawalRecoveryProcess(ctx, wirepeer.RoadmapACPWithdrawalRecoveryContext{Commit: latestCommitRecovery, ReceiptDir: recoveredReceiptDir, SourceWithdrawalDir: withdrawalOutcomeDir, Receipt: recoveredReceipt, SourceHeadRevision: uint64(head), Expected: sourceWithdrawalExpected})
			}

			clock := func() uint64 { return uint64(time.Now().Unix()) }
			// Explicit in-process joined lab only: keys and clock role are distinct,
			// but not different fault domains. All operations inside the existing
			// confirmation critical section are local bounded file/crypto work; no
			// external network/IPC provider may be introduced under that lock.
			var retention *retentionAnchor
			var commissionedPolicy *commissionedSourceAuthority
			var retained retentionAnchorHead
			var retentionConfig retentionAnchorConfig
			var retentionKey, retentionClockKey ed25519.PrivateKey
			var retentionSequence uint64
			var retentionVerified, retentionRejected int
			var gatewayTargetRevision uint64
			var validStoreFaultProof bool
			var retireConfirmed int
			var fourthVerified bool
			var lostRecovered bool
			retainedACK := map[uint64]wirepeer.RoadmapACPCommitOutcome{}
			retainedHeads := map[uint64]wirepeer.RoadmapACPRetentionHeadV2{}
			retainedExpected := []wirepeer.RoadmapACPRetentionExpectationV2{}

			if retentionGate || gatewayAnchorV2 || independentV3 {
				ap, ak, e := ed25519.GenerateKey(rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				cp, ck, e := ed25519.GenerateKey(rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				retentionKey, retentionClockKey = ak, ck
				defer clear(retentionKey)
				defer clear(retentionClockKey)
				retentionConfig = retentionAnchorConfig{Scope: store.scope, SourceOperator: store.floor.sourceOperator, Profile: store.floor.profile, SourcePin: [32]byte(pin), AnchorPin: [32]byte(ap), ClockPin: [32]byte(cp)}
			}
			retentionClock := func(_ context.Context, ch retentionClockChallenge) (retentionClockSample, error) {
				retentionSequence++
				low := clock()
				sample := retentionClockSample{Challenge: ch, Sequence: retentionSequence, Lower: low, Upper: low + 1}
				sample.Signature = [64]byte(ed25519.Sign(retentionClockKey, retentionClockSigningBytes(sample)))
				return sample, nil
			}
			// Read actual durable source floor, not its in-memory CAS result.
			// Start at the verified initial joined policy head, track every durable
			// renewal mutation; do not skip a generation or re-provision on error.
			syncRetention := func(ctx context.Context) error {
				if !retentionGate && !gatewayAnchorV2 && !independentV3 {
					return nil
				}
				if commissionedPolicy != nil {
					var e error
					retained, e = commissionedPolicy.syncHead(ctx, state.Revision)
					return e
				}
				f, e := store.floor.Load(ctx, store.floor.sourceOperator, store.floor.profile)
				if e != nil || f.Generation != state.Revision {
					return ErrFloorInvalid
				}
				if retention == nil {
					retention, retained, e = provisionRetentionAnchor(ctx, filepath.Join(root, "retention-anchor"), retentionConfig, retentionKey, f, retentionClock)
					return e
				}
				if f.Generation == retained.Body.SourceRevision {
					if f.Checkpoint != retained.Body.SourceCheckpoint {
						return ErrFloorInvalid
					}
					return nil
				}
				retained, e = retention.advance(ctx, retained.Pin, f, retentionClock)
				return e
			}
			ownerIndex := func(id [32]byte) int {
				for i, candidate := range ids {
					if id == candidate {
						return i
					}
				}
				return -1
			}
			denial := func(req VerifiedACPRequest) ACPDecision {
				return ACPDecision{Status: ACPResultStatusPolicyDenied, AuthorityGeneration: req.AuthorityGeneration()}
			}
			delegate := &testAuthorityService{generation: route.Key.AuthorityGeneration, decide: func(ctx context.Context, verified VerifiedACPRequest) (ACPDecision, error) {
				mu.Lock()
				defer mu.Unlock()
				i := ownerIndex(verified.DeviceID())
				input, ok := verified.Acquire()
				renew, renewing := verified.Renew()
				if renewing {
					input, ok = renew.AcquireRequest, true
				}
				if i < 0 || !ok || input.Key != requests[i].Key || input.Device != requests[i].Device ||
					!reflect.DeepEqual(input.Intent, requests[i].Intent) || !reflect.DeepEqual(input.Workload, requests[i].Workload) {
					return denial(verified), nil
				}
				at := clock()
				current, e := store.observe(ctx, at)
				if e != nil {
					return denial(verified), nil
				}
				state = current
				if renewing || (independentV3 && retention != nil) {
					if e = syncRetention(ctx); e != nil {
						return ACPDecision{}, e
					}
				}
				allowed := false
				var priorGeneration uint64
				for _, row := range state.Rows {
					if row.Device == input.Device && at < row.EntitlementUntil {
						if (!renewing && row.Phase == desktopPolicyAllowed) || (renewing && renewable && row.Phase == desktopPolicyIssued && row.Prepared == nil && row.GrantDigest == [32]byte(renew.PreviousGrant)) {
							allowed = true
							priorGeneration = row.effectiveLeaseGeneration()
						}
					}
				}
				if !allowed {
					return denial(verified), nil
				}
				var nonce [16]byte
				if _, e = rand.Read(nonce[:]); e != nil {
					return ACPDecision{}, e
				}
				grant, e := SignDemoRouteGrant(ctx, DemoRouteGrantInput{Key: input.Key, Intent: input.Intent, NotBefore: at, Nonce: nonce, KID: []byte("nbsr-roadmap-test-route")}, issuer)
				if e != nil {
					return ACPDecision{}, e
				}
				sign1, e := parseRouteGrantSign1(grant)
				if e != nil || sign1.verify([32]byte(issuerPub)) != nil {
					return ACPDecision{}, ErrBindingMismatch
				}
				value, e := decodeCBORExact(sign1.payload, defaultCBORLimits())
				fields, ok := value.(map[uint64]any)
				if e != nil || !ok || verifyRouteGrantFields(fields, VerificationContext{Key: input.Key, Intent: input.Intent, NowUnix: at}) != nil {
					return ACPDecision{}, ErrBindingMismatch
				}
				digest := sha256.Sum256(grant)
				if renewing {
					state, e = store.prepareSuccessor(ctx, state.Revision, at, verified.DeviceID(), [32]byte(renew.PreviousGrant), digest, priorGeneration, input.Intent.ExpiresAt)
					if e != nil {
						return ACPDecision{}, e
					}
					if e = syncRetention(ctx); e != nil {
						return ACPDecision{}, e
					}
					prepared[verified.DeviceID()] = digest
				} else {
					state, e = store.recordIssued(ctx, state.Revision, at, verified.DeviceID(), digest, input.Intent.ExpiresAt)
					if e != nil {
						return ACPDecision{}, e
					}
					if independentCommissioned {
						if e = syncRetention(ctx); e != nil {
							return ACPDecision{}, e
						}
					}
					issued[verified.DeviceID()] = digest
					if independentCommissioned {
						firstIssued[verified.DeviceID()] = firstIssueEvidence{verified, bytes.Clone(grant)}
					}
				}
				return ACPDecision{Status: ACPResultStatusSuccess, AuthorityGeneration: verified.AuthorityGeneration(), Artifact: grant}, nil
			}}
			acpSigner := newRecordingOperatorSigner(t, 15, 0x92)
			enrollmentSigner := newRecordingOperatorSigner(t, 16, 0x93)
			entries, capBytes := 32, uint64(8<<20)
			if independentScale || independentWide || endurance {
				entries, capBytes = 512, 64<<20
			}
			var authorityService SourceOperatorAuthority = delegate
			var authorityKeys ACPRequestKeyResolver = store
			var protectedIssuer *commissionedSourceOpaqueSigner
			if independentCommissioned {
				if err = syncRetention(ctx); err != nil {
					t.Fatal(err)
				}
				protectedIssuer = &commissionedSourceOpaqueSigner{Signer: issuer}
				commissionedPolicy, err = newCommissionedSourceAuthority(ctx, store, route, protectedIssuer, [32]byte(issuerPub), []byte("nbsr-roadmap-test-route"), retention, retained.Pin, retentionClock, clock)
				if err != nil {
					t.Fatal(err)
				}
				authorityService = commissionedPolicy
				authorityKeys = commissionedPolicy
			}
			runtime, err := NewSourceOperatorRuntime(SourceOperatorRuntimeConfig{
				SourceOperator: route.Key.SourceOperator, Profile: route.Key.Profile, ReplicaCount: 1, RequestKeys: authorityKeys, Authority: authorityService,
				Bootstrap: &testBootstrapAuthorizer{}, Enrollment: &testEnrollmentService{}, ACPResultSigner: acpSigner,
				EnrollmentResultSigner: enrollmentSigner, Idempotency: newTestFileIdempotencyStore(t, filepath.Join(root, "acp-idempotency.cbor"), entries, capBytes), NowUnix: clock,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer runtime.Close()
			server := newHTTP2TLSServer(t, runtime.ServeHTTP)
			server.StartTLS()
			defer server.Close()
			purpose, e := ACPResultSigningPurpose()
			if e != nil {
				t.Fatal(e)
			}
			issuers, e := NewStaticIssuerResolver([]IssuerRecord{{KID: acpSigner.kid, PublicKey: acpSigner.public, Purpose: purpose, Profile: route.Key.Profile, SourceOperator: route.Key.SourceOperator, Generation: 1, NotBefore: now - 1, ExpiresAt: now + credentialLifetime}})
			if e != nil {
				t.Fatal(e)
			}
			providers := make([]*HTTPProvider, ownerCount)
			// Bounded, sanitized diagnostics distinguish a verified authority
			// error from a transport failure on a slow hosted test runner.
			renewDiagnostics := make([]chan TransportDiagnostic, ownerCount)
			for i := range providers {
				renewDiagnostics[i] = make(chan TransportDiagnostic, 4)
				providers[i], e = NewHTTPProvider(HTTPProviderConfig{Diagnostics: renewDiagnostics[i], Endpoint: server.URL, TLSConfig: testTLSConfig(t, server), SourceOperator: route.Key.SourceOperator, Profile: route.Key.Profile, Signer: signers[i], ResultIssuers: issuers, RequestIDs: fixedRequestIDSource{value: requests[i].RequestID}, Options: HTTPProviderOptions{MaxAttempts: 1}, NowUnix: clock})
				if e != nil {
					t.Fatal(e)
				}
				defer providers[i].Close()
			}
			issue := func(ctx context.Context, id, proof [32]byte) ([]byte, error) {
				i := ownerIndex(id)
				if i < 0 {
					return nil, ErrUnknownIdentity
				}
				mu.Lock()
				requests[i].Key.ProofThumbprint = sha256.Sum256(proof[:])
				if independentV3 {
					requests[i].Intent.ExpiresAt = clock() + 10
					if independentCommissioned {
						requests[i].Intent.ExpiresAt = clock() + 20
					}
					requests[i].DeadlineUnix = clock() + 20
					if independentStream64 {
						requests[i].Intent.ExpiresAt = clock() + 16
						requests[i].DeadlineUnix = clock() + 30
					}
					if independentWide {
						requests[i].Intent.ExpiresAt = clock() + 50
						if independentStream64 {
							requests[i].Intent.ExpiresAt = clock() + 65
						}
						requests[i].DeadlineUnix = clock() + 30
					}
				}
				if endurance {
					requests[i].Intent.ExpiresAt = clock() + shortTTL
					requests[i].DeadlineUnix = clock() + 20
				}
				req := cloneACPRequest(requests[i])
				mu.Unlock()
				// The actual TLS13/HTTP2 ACP runtime signs policy denial for a
				// correctly authenticated, enrolled but not authorized device.
				if _, e := providers[i].Acquire(ctx, req); !errors.Is(e, ErrPolicyDenied) {
					return nil, fmt.Errorf("pre-authorization acquire: %w", errors.Join(ErrBindingMismatch, e))
				}
				mu.Lock()
				at := clock()
				var e error
				if commissionedPolicy != nil {
					state, e = commissionedPolicy.adminSnapshot(ctx)
				} else {
					state, e = store.observe(ctx, at)
				}
				if e == nil && independentCommissioned {
					e = syncRetention(ctx)
				}
				if e == nil {
					entitlement := uint64(180)
					if endurance {
						entitlement = elapsedSeconds
					}
					if commissionedPolicy != nil {
						state, e = commissionedPolicy.adminMutate(ctx, "grant", state.Revision, id, route.Intent.ServiceIdentity, entitlement)
					} else {
						state, e = store.grant(ctx, state.Revision, at, id, entitlement)
					}
					if e == nil && independentCommissioned {
						e = syncRetention(ctx)
					}
				}
				req.RequestID[1] ^= 0x61
				requests[i].RequestID = req.RequestID
				mu.Unlock()
				if e != nil {
					return nil, fmt.Errorf("admin source grant: %w", e)
				}
				result, e := providers[i].Acquire(ctx, req)
				if e != nil {
					return nil, fmt.Errorf("authorized acquire: %w", e)
				}
				mu.Lock()
				if commissionedPolicy != nil {
					state, e = store.observe(ctx, clock())
					if e == nil {
						e = syncRetention(ctx)
					}
					digest := sha256.Sum256(result.ExactRouteGrant)
					var verified VerifiedACPRequest
					if e == nil {
						verified, e = commissionedPolicy.requestEvidence(id, digest)
					}
					if e != nil {
						mu.Unlock()
						return nil, fmt.Errorf("source issue readback: %w", e)
					}
					issued[id] = digest
					firstIssued[id] = firstIssueEvidence{verified, bytes.Clone(result.ExactRouteGrant)}
				}
				digest := issued[id]
				mu.Unlock()
				sign1, e := parseRouteGrantSign1(result.ExactRouteGrant)
				if e != nil || sign1.verify([32]byte(issuerPub)) != nil || sha256.Sum256(result.ExactRouteGrant) != digest {
					return nil, ErrBindingMismatch
				}
				return result.ExactRouteGrant, nil
			}
			before := func(ctx context.Context, id, digest [32]byte) error {
				mu.Lock()
				i := ownerIndex(id)
				if !isTarget(i) || i < 0 || digest != issued[id] {
					mu.Unlock()
					return ErrBindingMismatch
				}
				at := clock()
				var e error
				if commissionedPolicy != nil {
					state, e = commissionedPolicy.adminSnapshot(ctx)
				} else {
					state, e = store.observe(ctx, at)
				}
				if e == nil && independentV3 {
					e = syncRetention(ctx)
				}
				if e == nil {
					if commissionedPolicy != nil {
						state, e = commissionedPolicy.adminMutate(ctx, "revoke", state.Revision, id, route.Intent.ServiceIdentity, 0)
					} else {
						state, e = store.revoke(ctx, state.Revision, at, id)
					}
				}
				if e == nil && independentV3 {
					e = syncRetention(ctx)
				}
				original := cloneACPRequest(requests[i])
				mu.Unlock()
				if e != nil {
					return e
				}
				fresh := cloneACPRequest(original)
				fresh.RequestID[1] ^= 0x37
				if independentWide || endurance || independentCommissioned {
					fresh.DeadlineUnix = clock() + 20
				}
				if _, e = providers[i].Acquire(ctx, fresh); !errors.Is(e, ErrPolicyDenied) {
					return fmt.Errorf("fresh source denial: %w", errors.Join(ErrBindingMismatch, e))
				}
				if independentWide && lastRenew[i].AcquireRequest.DeadlineUnix <= clock() {
					return nil
				}
				// Frozen idempotency returns the exact old signed result; that
				// is not new authority. The same gateway must deny its use.
				var replayed ProviderGrant
				if renewable {
					replayed, e = providers[i].Renew(ctx, lastRenew[i])
				} else {
					replayed, e = providers[i].Acquire(ctx, original)
				}
				replayDigest := digest
				if preparedV2 {
					mu.Lock()
					replayDigest = prepared[id]
					mu.Unlock()
				}
				if e != nil || sha256.Sum256(replayed.ExactRouteGrant) != replayDigest {
					return fmt.Errorf("exact source retry: %w", errors.Join(ErrBindingMismatch, e))
				}
				return nil
			}
			confirmed := func(ctx context.Context, id, digest [32]byte) error {
				mu.Lock()
				defer mu.Unlock()
				i := ownerIndex(id)
				if !isTarget(i) || i < 0 || digest != issued[id] {
					return ErrBindingMismatch
				}
				at := clock()
				var e error
				state, e = store.observe(ctx, at)
				if e == nil && independentV3 {
					e = syncRetention(ctx)
				}
				if e == nil {
					state, e = store.confirmWithdrawal(ctx, state.Revision, at, id, digest)
				}
				if e == nil && independentV3 {
					e = syncRetention(ctx)
				}
				return e
			}
			if renewable {
				renewIssue := func(ctx context.Context, id, prior [32]byte, generation, expires uint64) ([]byte, error) {
					i := ownerIndex(id)
					if i < 0 || generation == 0 || (endurance && generation >= 256) || (independentScale && generation > rounds) || (!independentScale && !endurance && (generation > 4 || (generation == 4 && !compactFourthV3) || (!compactThreeV3 && generation != 1))) {
						return nil, ErrBindingMismatch
					}
					mu.Lock()
					req := cloneACPRequest(requests[i])
					req.Intent.ExpiresAt = expires
					req.DeadlineUnix = clock() + 20
					if independentWide || independentStream64 || independentCommissioned {
						req.DeadlineUnix = clock() + 30
					}
					if independentScale || endurance {
						if _, e := rand.Read(req.RequestID[:]); e != nil {
							mu.Unlock()
							return nil, e
						}
					} else {
						if generation > 1 {
							req.RequestID[2] ^= byte(0x50 + generation)
						}
						req.RequestID[2] ^= byte(0x51 + generation)
					}
					requests[i] = req
					lastRenew[i] = RenewRequest{AcquireRequest: req, PreviousGrant: RouteGrantDigest(prior)}
					pending := lastRenew[i]
					mu.Unlock()
					for len(renewDiagnostics[i]) > 0 {
						<-renewDiagnostics[i]
					}
					result, e := providers[i].Renew(ctx, pending)
					if e != nil {
						var verified *VerifiedACPSemanticError
						if errors.As(e, &verified) && verified.Verified() {
							t.Logf("renew generation=%d owner-index=%d verified-status=%s", generation, i, verified.Status())
						}
						select {
						case hint := <-renewDiagnostics[i]:
							t.Logf("renew generation=%d owner-index=%d transport-class=%d", generation, i, hint)
						default:
							t.Logf("renew generation=%d owner-index=%d no transport diagnostic", generation, i)
						}
						return nil, e
					}
					mu.Lock()
					if commissionedPolicy != nil {
						state, e = store.observe(ctx, clock())
						if e == nil {
							e = syncRetention(ctx)
						}
						digest := sha256.Sum256(result.ExactRouteGrant)
						var verified VerifiedACPRequest
						if e == nil {
							verified, e = commissionedPolicy.requestEvidence(id, digest)
						}
						if e != nil {
							mu.Unlock()
							return nil, e
						}
						if _, ok := verified.Renew(); !ok {
							mu.Unlock()
							return nil, ErrBindingMismatch
						}
						prepared[id] = digest
						renewWires[id] = bytes.Clone(result.ExactRouteGrant)
					}
					digest := prepared[id]
					mu.Unlock()
					if sha256.Sum256(result.ExactRouteGrant) != digest {
						return nil, ErrBindingMismatch
					}
					if independentWide {
						replay, e := providers[i].Renew(ctx, pending)
						if e != nil || !bytes.Equal(replay.ExactRouteGrant, result.ExactRouteGrant) {
							return nil, fmt.Errorf("wide exact source retry: %w", errors.Join(ErrBindingMismatch, e))
						}
					}
					return result.ExactRouteGrant, nil
				}

				gatewayPin := protectedHooks.ReceiptSignerPin
				openGateway := protectedHooks.OpenReceiptSigner
				if openGateway == nil {
					pub, key, e := ed25519.GenerateKey(rand.Reader)
					if e != nil {
						t.Fatal(e)
					}
					defer clear(key)
					gatewayPin = [32]byte(pub)
					openGateway = func() (ed25519.PrivateKey, error) { return append(ed25519.PrivateKey(nil), key...), nil }
				}
				if independentV3 {
					cfg := wirepeer.RoadmapACPRetentionConfigV2{Scope: retentionConfig.Scope, SourceOperator: retentionConfig.SourceOperator, Profile: retentionConfig.Profile, SourcePin: retentionConfig.SourcePin, AnchorPin: retentionConfig.AnchorPin, ClockPin: retentionConfig.ClockPin}
					var selected wirepeer.RoadmapAuthorityV3Profile
					var lastFloor wirepeer.RoadmapACPRetentionFloorV2
					initialRows := make(map[[32]byte]wirepeer.RoadmapAuthorityV3Row, ownerCount)
					confirmations := 0
					perOwner := make([]uint64, ownerCount)
					var terminalRevision uint64
					var pendingPin [32]byte
					pinSourceForV3 := [32]byte(pin)
					pendingDir := filepath.Join(root, "source-v3-pending")
					if independentFailure != 0 {
						if e := CreateLocalOperatorDirectory(pendingDir); e != nil {
							t.Fatal(e)
						}
					}
					terminalVerified := false
					getFloor := func(c context.Context) (wirepeer.RoadmapACPRetentionFloorV2, error) {
						var zero wirepeer.RoadmapACPRetentionFloorV2
						f, e := store.floor.Load(c, store.floor.sourceOperator, store.floor.profile)
						if e != nil || f.Generation != state.Revision || retained.Body.SourceRevision != f.Generation || retained.Body.SourceCheckpoint != f.Checkpoint {
							return zero, ErrFloorInvalid
						}
						fresh, e := queryRetentionReadback(c, retentionConfig, f, retained.Pin, func(c context.Context, ch retentionClockChallenge) (retentionFreshReadback, error) {
							return retention.freshReadback(c, ch, retentionClock)
						})
						if e != nil || fresh.SourceRevision != state.Revision || fresh.SourceCheckpoint != f.Checkpoint || fresh.AnchorPin != retained.Pin {
							return zero, ErrFloorInvalid
						}
						return wirepeer.RoadmapACPRetentionFloorV2{SourceOperator: f.SourceOperator, Profile: f.Profile, Generation: uint64(f.Generation), Checkpoint: [32]byte(f.Checkpoint), SignedEvidence: bytes.Clone(f.SignedEvidence)}, nil
					}
					hooks := wirepeer.RoadmapAuthorityV3JoinHooks{
						Stream64: independentStream64, Refill: independentRefill, RefillLoss: independentRefillLoss, RefillBad: independentRefillBad, Config: cfg, Policy: [32]byte(route.Key.PolicyHash), GatewayPin: gatewayPin, OpenGateway: openGateway, Issue: renewIssue, Rounds: rounds, Failure: independentFailure,
						Initial: func(c context.Context, p wirepeer.RoadmapAuthorityV3Profile, rows []wirepeer.RoadmapAuthorityV3Row) ([]wirepeer.RoadmapAuthorityV3Initial, wirepeer.RoadmapACPRetentionFloorV2, error) {
							mu.Lock()
							defer mu.Unlock()
							var zero wirepeer.RoadmapACPRetentionFloorV2
							if len(rows) != ownerCount || int(p.OwnerCount) != ownerCount || p.Scope != cfg.Scope || p.SourceOperator != cfg.SourceOperator || p.SourceProfile != cfg.Profile || p.Source != cfg.SourcePin || p.Anchor != cfg.AnchorPin || p.Clock != cfg.ClockPin || p.Gateway != gatewayPin || p.Issuer != [32]byte(issuerPub) || p.Policy != [32]byte(route.Key.PolicyHash) || p.Service != route.Intent.ServiceIdentity {
								return nil, zero, ErrBindingMismatch
							}
							at := clock()
							var e error
							state, e = store.observe(c, at)
							if e == nil {
								e = syncRetention(c)
							}
							if e != nil {
								return nil, zero, e
							}
							f, e := getFloor(c)
							if e != nil {
								return nil, zero, e
							}
							claims := make([]wirepeer.RoadmapAuthorityV3Initial, 0, ownerCount)
							for _, r := range rows {
								i := ownerIndex(r.Owner)
								if i < 0 || r.Current != issued[r.Owner] || r.Generation != 1 || r.Binding != ([32]byte{}) || sha256.Sum256(r.Proof[:]) != [32]byte(requests[i].Key.ProofThumbprint) || r.Deadline <= int64(at) || initialRows[r.Owner].Owner != ([32]byte{}) {
									return nil, zero, ErrBindingMismatch
								}
								match := false
								for _, row := range state.Rows {
									if row.Device.ID == r.Owner && row.Phase == desktopPolicyIssued && row.GrantDigest == r.Current && row.IssuedUntil == uint64(r.Deadline) && uint64(r.HardDeadline) <= row.EntitlementUntil && (!endurance || uint64(r.HardDeadline) == row.EntitlementUntil) {
										match = true
									}
								}
								if !match {
									return nil, zero, ErrBindingMismatch
								}
								claim, e := wirepeer.SignRoadmapAuthorityV3Initial(p, r, f, anchor)
								if e != nil {
									return nil, zero, e
								}
								claims = append(claims, claim)
								initialRows[r.Owner] = r
							}
							selected = p
							lastFloor = f
							return claims, f, nil
						},
						Confirm: func(c context.Context, dir string, p wirepeer.RoadmapAuthorityV3Profile, expectedPin [32]byte, applied wirepeer.RoadmapAuthorityV3Applied, d wirepeer.RoadmapAuthorityV3Decision) (_ wirepeer.RoadmapAuthorityV3Outcome, _ wirepeer.RoadmapACPRetentionFloorV2, confirmErr error) {
							mu.Lock()
							defer mu.Unlock()
							var zero wirepeer.RoadmapAuthorityV3Outcome
							var zf wirepeer.RoadmapACPRetentionFloorV2
							i := ownerIndex(d.Owner)
							r := initialRows[d.Owner]
							phase := "applied checkpoint binding"
							defer func() {
								if independentWide && confirmErr != nil {
									t.Logf("wide source confirmation refused: phase=%s binding_mismatch=%t invalid_floor=%t context_done=%t", phase, errors.Is(confirmErr, ErrBindingMismatch), errors.Is(confirmErr, ErrFloorInvalid), c.Err() != nil)
								}
							}()
							if i < 0 || p != selected || d.Request.Device != r.Device || d.Request.Proof != r.Proof || d.Request.Previous != issued[d.Owner] || d.Successor != prepared[d.Owner] || applied.Body.PriorSourceFloor != lastFloor.Generation || applied.Body.PriorSourceCheckpoint != lastFloor.Checkpoint || sha256.Sum256(d.Request.Proof[:]) != [32]byte(requests[i].Key.ProofThumbprint) || wirepeer.VerifyRoadmapAuthorityV3Applied(dir, p, expectedPin, applied, d) != nil {
								return zero, zf, ErrBindingMismatch
							}
							wrongPin := expectedPin
							wrongPin[0] ^= 1
							wrongDecision := d
							wrongDecision.Request.Channel[0] ^= 1
							altered := applied
							altered.Signature[0] ^= 1
							if wirepeer.VerifyRoadmapAuthorityV3Applied(dir, p, wrongPin, applied, d) == nil ||
								wirepeer.VerifyRoadmapAuthorityV3Applied(dir, p, expectedPin, applied, wrongDecision) == nil ||
								wirepeer.VerifyRoadmapAuthorityV3Applied(dir, p, expectedPin, altered, d) == nil {
								return zero, zf, ErrBindingMismatch
							}
							phase = "source observation"
							at := clock()
							var e error
							state, e = store.observe(c, at)
							if e == nil {
								e = syncRetention(c)
							}
							if e != nil {
								return zero, zf, e
							}
							found := false
							for _, row := range state.Rows {
								if row.Device.ID == d.Owner && row.Phase == desktopPolicyIssued && row.GrantDigest == d.Request.Previous && row.effectiveLeaseGeneration() == d.Request.Generation && row.Prepared != nil && row.Prepared.Digest == d.Successor && row.Prepared.Generation == d.Generation && row.Prepared.IssuedAt == d.IssuedAt && row.Prepared.ExpiresAt == uint64(d.Deadline) {
									found = true
								}
							}
							if !found {
								return zero, zf, ErrBindingMismatch
							}
							if commissionedPolicy != nil {
								wire, ok := renewWires[d.Owner]
								if !ok {
									return zero, zf, ErrBindingMismatch
								}
								badWire := bytes.Clone(wire)
								badWire[len(badWire)-1] ^= 1
								if _, _, e = commissionedPolicy.confirmRenewal(c, dir, p, expectedPin, applied, d, badWire); e == nil {
									return zero, zf, ErrBindingMismatch
								}
								if _, _, e = commissionedPolicy.confirmRenewal(c, dir, p, wrongPin, applied, d, wire); e == nil {
									return zero, zf, ErrBindingMismatch
								}
								if _, _, e = commissionedPolicy.confirmRenewal(c, dir, p, expectedPin, altered, d, wire); e == nil {
									return zero, zf, ErrBindingMismatch
								}
								// An authenticated sibling request cannot confirm this owner's
								// signed applied checkpoint, even with the correct wire digest.
								commissionedPolicy.control.Lock()
								saved := commissionedPolicy.evidence[d.Owner]
								bad := saved
								bad.Request = commissionedPolicy.evidence[ids[1-i]].Request
								commissionedPolicy.evidence[d.Owner] = bad
								commissionedPolicy.control.Unlock()
								_, _, wrongEvidence := commissionedPolicy.confirmRenewal(c, dir, p, expectedPin, applied, d, wire)
								commissionedPolicy.control.Lock()
								commissionedPolicy.evidence[d.Owner] = saved
								commissionedPolicy.control.Unlock()
								if wrongEvidence == nil {
									return zero, zf, ErrBindingMismatch
								}
								beforeSigning := protectedSource.calls
								outcome, f, e := commissionedPolicy.confirmRenewal(c, dir, p, expectedPin, applied, d, wire)
								if e != nil {
									return zero, zf, e
								}
								if protectedSource.calls <= beforeSigning {
									return zero, zf, ErrBindingMismatch
								}
								old, e := wirepeer.SignRoadmapAuthorityV3Outcome(dir, p, expectedPin, applied, d, f, anchor)
								if e != nil || old.Signature != outcome.Signature {
									return zero, zf, ErrBindingMismatch
								}
								if _, e = wirepeer.SignRoadmapAuthorityV3CommissionedOutcome(dir, p, expectedPin, applied, d, f, commissionedBadIssuer{anchor}); e == nil {
									return zero, zf, ErrBindingMismatch
								}
								if _, _, e = commissionedPolicy.confirmRenewal(c, dir, p, expectedPin, applied, d, wire); e == nil {
									return zero, zf, ErrBindingMismatch
								}
								state, e = store.observe(c, clock())
								if e == nil {
									e = syncRetention(c)
								}
								if e != nil {
									return zero, zf, e
								}
								clear(wire)
								delete(renewWires, d.Owner)
								issued[d.Owner] = d.Successor
								delete(prepared, d.Owner)
								lastFloor = f
								confirmations++
								perOwner[i]++
								return outcome, f, nil
							}
							if independentFailure == 1 && i == target {
								pendingPin, e = store.persistSourceAuthorityV3Expectation(c, pendingDir, dir, p, expectedPin, applied, d, state.Revision)
								if e != nil {
									return zero, zf, e
								}
								if _, e = store.persistSourceAuthorityV3Expectation(c, pendingDir, dir, p, expectedPin, applied, d, state.Revision); e == nil {
									return zero, zf, ErrBindingMismatch
								}
								return zero, zf, ErrProviderUnavailable
							}
							phase = "durable successor confirmation"
							state, e = store.confirmSuccessor(c, state.Revision, at, d.Owner, d.Request.Previous, d.Successor, d.Request.Generation)
							if e == nil {
								e = syncRetention(c)
							}
							if e != nil {
								return zero, zf, e
							}
							phase = "committed source readback"
							committed := state.Revision
							state, e = store.observe(c, at)
							if e != nil || state.Revision != committed {
								return zero, zf, ErrBindingMismatch
							}
							found = false
							for _, row := range state.Rows {
								if row.Device.ID == d.Owner && row.Phase == desktopPolicyIssued && row.GrantDigest == d.Successor && row.PreviousDigest != nil && *row.PreviousDigest == d.Request.Previous && row.Prepared == nil && row.effectiveLeaseGeneration() == d.Generation && row.IssuedAt == d.IssuedAt && row.IssuedUntil == uint64(d.Deadline) {
									found = true
								}
							}
							if !found {
								return zero, zf, ErrBindingMismatch
							}
							phase = "signed retention floor readback"
							f, e := getFloor(c)
							if e != nil {
								return zero, zf, e
							}
							phase = "source outcome signature"
							outcome, e := wirepeer.SignRoadmapAuthorityV3Outcome(dir, p, expectedPin, applied, d, f, anchor)
							if e != nil {
								return zero, zf, e
							}
							if independentFailure == 2 && i == target {
								pendingPin, e = store.persistSourceAuthorityV3Expectation(c, pendingDir, dir, p, expectedPin, applied, d, state.Revision)
								if e != nil {
									return zero, zf, e
								}
								if _, e = store.persistSourceAuthorityV3Expectation(c, pendingDir, dir, p, expectedPin, applied, d, state.Revision); e == nil {
									return zero, zf, ErrBindingMismatch
								}
							}

							issued[d.Owner] = d.Successor
							delete(prepared, d.Owner)
							lastFloor = f
							confirmations++
							perOwner[i]++
							return outcome, f, nil
						},
						BeforePending: func(c context.Context, owner, prior, successor [32]byte) error {
							if independentFailure == 0 || owner != ids[target] || pendingPin == ([32]byte{}) {
								return ErrBindingMismatch
							}
							mu.Lock()
							record, e := readSourceAuthorityV3Expectation(pendingDir, selected, owner, pendingPin)
							if e != nil || record.Body.Applied.Body.Decision.Request.Previous != prior || record.Body.Applied.Body.Decision.Successor != successor {
								mu.Unlock()
								return ErrBindingMismatch
							}
							at := clock()
							state, e = store.observe(c, at)
							if e == nil {
								e = syncRetention(c)
							}
							if e == nil {
								state, e = store.revoke(c, state.Revision, at, owner)
							}
							if e == nil {
								e = syncRetention(c)
							}
							original := cloneACPRequest(requests[target])
							replay := lastRenew[target]
							mu.Unlock()
							if e != nil {
								return e
							}
							fresh := cloneACPRequest(original)
							fresh.RequestID[1] ^= 0x37
							if _, e = providers[target].Acquire(c, fresh); !errors.Is(e, ErrPolicyDenied) {
								return ErrBindingMismatch
							}
							res, e := providers[target].Renew(c, replay)
							if e != nil || sha256.Sum256(res.ExactRouteGrant) != successor {
								return ErrBindingMismatch
							}
							return nil
						},
						PendingTerminal: func(c context.Context, dir string, p wirepeer.RoadmapAuthorityV3Profile, pin [32]byte, applied wirepeer.RoadmapAuthorityV3Applied, t wirepeer.RoadmapAuthorityV3Terminal) error {
							mu.Lock()
							defer mu.Unlock()
							if independentFailure == 0 || p != selected || applied.Body.Decision.Owner != ids[target] || pendingPin == ([32]byte{}) {
								return ErrBindingMismatch
							}
							record, e := readSourceAuthorityV3Expectation(pendingDir, p, ids[target], pendingPin)
							if e != nil || record.Body.Applied != applied {
								return ErrBindingMismatch
							}
							if (independentFailure == 1 && record.Body.Lineage != "prepared") || (independentFailure == 2 && record.Body.Lineage != "committed") {
								return ErrBindingMismatch
							}
							// Fresh child receives public pins/evidence only, no key.
							if e = exerciseAuthorityV3PendingPublicReader(c, authorityV3PendingPublicInput{SourceDir: pendingDir, GatewayDir: dir, Profile: p, Owner: ids[target], SourcePin: pendingPin, GatewayPin: pin, Terminal: t}); e != nil {
								return e
							}
							// Forged record with a recomputed file hash must not be trusted.
							tampered := record
							tampered.Signature[0] ^= 1
							raw, e := json.Marshal(tampered)
							if e != nil {
								return e
							}
							corruptDir := filepath.Join(root, "source-v3-corrupt")
							if e = CreateLocalOperatorDirectory(corruptDir); e != nil {
								return e
							}
							if e = writeEnrollmentStateIntegrityBlobAtomically(sourceAuthorityV3ExpectationPath(corruptDir, ids[target]), raw); e != nil {
								return e
							}
							if _, e = readSourceAuthorityV3Expectation(corruptDir, p, ids[target], sha256.Sum256(raw)); e == nil {
								return ErrBindingMismatch
							}
							// Only after gateway sibling traffic and fresh use were verified,
							// reopen actual source state before terminal CAS.
							// Cover the time-only source mutation before reopen; then use
							// exactly that observation for the quarantine CAS, not an
							// unobserved two-revision jump in the independent anchor.
							at := clock()
							state, e = store.observe(c, at)
							if e == nil {
								e = syncRetention(c)
							}
							if e != nil {
								return fmt.Errorf("pre-reopen time floor: %w", e)
							}
							reopened, restored, e := openDesktopMultiPolicyStore(c, filepath.Join(root, "state"), filepath.Join(root, "anchor"), route, pinSourceForV3, anchor, at)
							if e != nil {
								return fmt.Errorf("source reopen: %w", e)
							}
							store, state = reopened, restored
							if e = syncRetention(c); e != nil {
								return fmt.Errorf("reopen quarantine floor: %w", e)
							}
							at = clock()
							state, e = store.observe(c, at)
							if e == nil {
								e = syncRetention(c)
							}
							if e != nil {
								return fmt.Errorf("pre-terminal time floor: %w", e)
							}
							revision := state.Revision
							wrongPin := pendingPin
							wrongPin[0] ^= 1
							wrongGate := pin
							wrongGate[0] ^= 1
							wrongOwner := ids[target]
							wrongOwner[0] ^= 1
							altered := t
							altered.Signature[0] ^= 1
							if _, e = store.confirmAuthorityV3Withdrawal(c, revision, at, dir, p, pin, t, pendingDir, ids[target], wrongPin); e == nil {
								return ErrBindingMismatch
							}
							if _, e = store.confirmAuthorityV3Withdrawal(c, revision, at, dir, p, wrongGate, t, pendingDir, ids[target], pendingPin); e == nil {
								return ErrBindingMismatch
							}
							if _, e = store.confirmAuthorityV3Withdrawal(c, revision, at, dir, p, pin, t, pendingDir, wrongOwner, pendingPin); e == nil {
								return ErrBindingMismatch
							}
							if _, e = store.confirmAuthorityV3Withdrawal(c, revision, at, dir, p, pin, altered, pendingDir, ids[target], pendingPin); e == nil {
								return ErrBindingMismatch
							}
							state, e = store.confirmAuthorityV3Withdrawal(c, revision, at, dir, p, pin, t, pendingDir, ids[target], pendingPin)
							if e != nil {
								return fmt.Errorf("pending terminal CAS: %w", e)
							}
							if e = syncRetention(c); e != nil {
								return fmt.Errorf("pending terminal floor: %w", e)
							}
							if _, e = store.confirmAuthorityV3Withdrawal(c, state.Revision, at, dir, p, pin, t, pendingDir, ids[target], pendingPin); e == nil {
								return ErrBindingMismatch
							}
							terminalVerified = true
							terminalRevision = t.Body.Revision
							return nil
						},
						Terminal: func(c context.Context, dir string, p wirepeer.RoadmapAuthorityV3Profile, pin [32]byte, terminal wirepeer.RoadmapAuthorityV3Terminal, owner, digest [32]byte) error {
							if p != selected || !isTarget(ownerIndex(owner)) || digest != issued[owner] || wirepeer.VerifyRoadmapAuthorityV3Terminal(dir, p, pin, terminal, owner, digest) != nil {
								return ErrBindingMismatch
							}
							wrongOwner := owner
							wrongOwner[0] ^= 1
							wrongPin := pin
							wrongPin[0] ^= 1
							altered := terminal
							altered.Signature[0] ^= 1
							if wirepeer.VerifyRoadmapAuthorityV3Terminal(dir, p, pin, terminal, wrongOwner, digest) == nil ||
								wirepeer.VerifyRoadmapAuthorityV3Terminal(dir, p, wrongPin, terminal, owner, digest) == nil ||
								wirepeer.VerifyRoadmapAuthorityV3Terminal(dir, p, pin, altered, owner, digest) == nil {
								return ErrBindingMismatch
							}
							if commissionedPolicy != nil {
								if e := commissionedPolicy.confirmTerminal(c, dir, p, wrongPin, terminal, owner, digest); e == nil {
									return ErrBindingMismatch
								}
								if e := commissionedPolicy.confirmTerminal(c, dir, p, pin, altered, owner, digest); e == nil {
									return ErrBindingMismatch
								}
								if e := commissionedPolicy.confirmTerminal(c, dir, p, pin, terminal, wrongOwner, digest); e == nil {
									return ErrBindingMismatch
								}
								if e := commissionedPolicy.confirmTerminal(c, dir, p, pin, terminal, owner, digest); e != nil {
									return e
								}
								if e := commissionedPolicy.confirmTerminal(c, dir, p, pin, terminal, owner, digest); e == nil {
									return ErrBindingMismatch
								}
								mu.Lock()
								var e error
								state, e = store.observe(c, clock())
								if e == nil {
									e = syncRetention(c)
								}
								mu.Unlock()
								if e != nil {
									return e
								}
							} else if e := confirmed(c, owner, digest); e != nil {
								return e
							}
							terminalVerified = true
							terminalRevision = terminal.Body.Revision
							return nil
						},
					}
					if independentCommissioned {
						readback := func(c context.Context, ch retentionClockChallenge) (retentionFreshReadback, error) {
							return retention.freshReadback(c, ch, retentionClock)
						}
						hooks.Commission = func(c context.Context, p wirepeer.RoadmapAuthorityV3Profile) (wirepeer.RoadmapAuthorityV3Commission, wirepeer.RoadmapACPRetentionFloorV2, error) {
							mu.Lock()
							defer mu.Unlock()
							var zero wirepeer.RoadmapAuthorityV3Commission
							var zf wirepeer.RoadmapACPRetentionFloorV2
							if int(p.OwnerCount) != ownerCount || p.Scope != cfg.Scope || p.SourceOperator != cfg.SourceOperator || p.SourceProfile != cfg.Profile || p.Source != cfg.SourcePin || p.Anchor != cfg.AnchorPin || p.Clock != cfg.ClockPin || p.Gateway != gatewayPin || p.Issuer != [32]byte(issuerPub) || p.Policy != [32]byte(route.Key.PolicyHash) || p.Service != route.Intent.ServiceIdentity {
								return zero, zf, ErrBindingMismatch
							}
							var e error
							state, e = store.observe(c, clock())
							if e == nil {
								e = syncRetention(c)
							}
							if e != nil {
								return zero, zf, e
							}
							wrong := p
							wrong.WideOwners[0] = [32]byte{1}
							if _, _, e = store.signCommissionedRoster(c, wrong, route, retained.Pin, readback, clock); e == nil {
								return zero, zf, ErrBindingMismatch
							}
							badPin := retained.Pin
							badPin[0] ^= 1
							if _, _, e = store.signCommissionedRoster(c, p, route, badPin, readback, clock); e == nil {
								return zero, zf, ErrBindingMismatch
							}
							roster, f, e := commissionedPolicy.commission(c, p)
							if e != nil {
								return zero, zf, e
							}
							selected, lastFloor = p, f
							return roster, f, nil
						}
						hooks.HardDeadline = func(c context.Context, id [32]byte) (uint64, error) {
							mu.Lock()
							defer mu.Unlock()
							for _, row := range state.Rows {
								if row.Device.ID == id && row.Phase == desktopPolicyIssued {
									return row.EntitlementUntil, nil
								}
							}
							return 0, ErrBindingMismatch
						}
						hooks.FirstGrant = func(c context.Context, dir string, p wirepeer.RoadmapAuthorityV3Profile, prior [32]byte, r wirepeer.RoadmapAuthorityV3Row, issuedAt int64) (wirepeer.RoadmapAuthorityV3FirstGrant, wirepeer.RoadmapACPRetentionFloorV2, error) {
							mu.Lock()
							defer mu.Unlock()
							var zero wirepeer.RoadmapAuthorityV3FirstGrant
							var zf wirepeer.RoadmapACPRetentionFloorV2
							i := ownerIndex(r.Owner)
							if i < 0 || p != selected || r.Current != issued[r.Owner] || r.Generation != 1 || initialRows[r.Owner].Owner != ([32]byte{}) {
								return zero, zf, ErrBindingMismatch
							}
							var e error
							state, e = store.observe(c, clock())
							if e == nil {
								e = syncRetention(c)
							}
							if e != nil {
								return zero, zf, e
							}
							issue, ok := firstIssued[r.Owner]
							if !ok {
								return zero, zf, ErrBindingMismatch
							}
							sign := func(row wirepeer.RoadmapAuthorityV3Row, req VerifiedACPRequest, wire, kid []byte, gatewayPin, anchorPin [32]byte, prev wirepeer.RoadmapACPRetentionFloorV2) (wirepeer.RoadmapAuthorityV3FirstGrant, wirepeer.RoadmapACPRetentionFloorV2, error) {
								return store.signCommissionedFirstGrant(c, dir, p, route, gatewayPin, row, prev, req, wire, kid, anchorPin, readback, clock)
							}
							kid := []byte("nbsr-roadmap-test-route")
							badWire := bytes.Clone(issue.Wire)
							badWire[len(badWire)-1] ^= 1
							badRow := r
							badRow.Proof[0] ^= 1
							badPrior := prior
							badPrior[0] ^= 1
							badPin := retained.Pin
							badPin[0] ^= 1
							if _, _, e = sign(r, VerifiedACPRequest{}, issue.Wire, kid, prior, retained.Pin, lastFloor); e == nil {
								return zero, zf, ErrBindingMismatch
							}
							if _, _, e = sign(badRow, issue.Request, issue.Wire, kid, prior, retained.Pin, lastFloor); e == nil {
								return zero, zf, ErrBindingMismatch
							}
							if _, _, e = sign(r, issue.Request, badWire, kid, prior, retained.Pin, lastFloor); e == nil {
								return zero, zf, ErrBindingMismatch
							}
							if _, _, e = sign(r, issue.Request, issue.Wire, []byte("wrong"), prior, retained.Pin, lastFloor); e == nil {
								return zero, zf, ErrBindingMismatch
							}
							if _, _, e = sign(r, issue.Request, issue.Wire, kid, badPrior, retained.Pin, lastFloor); e == nil {
								return zero, zf, ErrBindingMismatch
							}
							if _, _, e = sign(r, issue.Request, issue.Wire, kid, prior, badPin, lastFloor); e == nil {
								return zero, zf, ErrBindingMismatch
							}
							if _, _, e = sign(r, issue.Request, issue.Wire, kid, prior, retained.Pin, zf); e == nil {
								return zero, zf, ErrBindingMismatch
							}
							result, f, e := commissionedPolicy.firstGrant(c, dir, p, prior, r, issue.Wire)
							if e != nil {
								return zero, zf, e
							}
							if result.Body.IssuedAt != issuedAt {
								return zero, zf, ErrBindingMismatch
							}
							delete(firstIssued, r.Owner)
							clear(issue.Wire)
							initialRows[r.Owner] = r
							lastFloor = f
							return result, f, nil
						}
					}
					if endurance {
						hooks.EnduranceSeconds = elapsedSeconds
						hooks.HardDeadline = func(c context.Context, id [32]byte) (uint64, error) {
							mu.Lock()
							defer mu.Unlock()
							for _, row := range state.Rows {
								if row.Device.ID == id && row.Phase == desktopPolicyIssued && row.EntitlementUntil-row.EntitlementStart == elapsedSeconds {
									return row.EntitlementUntil, nil
								}
							}
							return 0, ErrBindingMismatch
						}
						hooks.Expired = func(c context.Context, id, digest [32]byte, hard uint64) error {
							mu.Lock()
							at := clock()
							if at < hard || id != ids[1-target] || digest != issued[id] {
								mu.Unlock()
								return ErrBindingMismatch
							}
							var e error
							state, e = store.observe(c, at)
							if e == nil {
								e = syncRetention(c)
							}
							if e == nil {
								_, e = getFloor(c)
							}
							if e != nil {
								mu.Unlock()
								return e
							}
							found := false
							for _, row := range state.Rows {
								if row.Device.ID == id && row.EntitlementUntil == hard && row.IssuedUntil == hard && row.Phase == desktopPolicyRevoking && !row.RevokeIntent {
									found = true
								}
							}
							if !found {
								mu.Unlock()
								return ErrBindingMismatch
							}
							i := ownerIndex(id)
							req := cloneACPRequest(requests[i])
							req.Intent.ExpiresAt = at + shortTTL
							req.DeadlineUnix = at + 20
							if _, e = rand.Read(req.RequestID[:]); e != nil {
								mu.Unlock()
								return e
							}
							requests[i] = req
							mu.Unlock()
							if _, e = providers[i].Acquire(c, req); !errors.Is(e, ErrPolicyDenied) {
								return fmt.Errorf("expired source explicit denial: %w", errors.Join(ErrBindingMismatch, e))
							}
							return nil
						}
					}
					gatewayRoot := idempotencyTestRoot(t)
					if independentCommissioned {
						// The source verifies the gateway store's writer ACL. Protect only
						// this freshly owned fixture before the worker creates its child.
						if e := setLocalOperatorDirectoryACL(gatewayRoot); e != nil {
							t.Fatal(e)
						}
					}
					if e := wirepeer.RoadmapAuthorityV3Joined(ctx, gatewayRoot, [32]byte(issuerPub), ids, target, issue, before, hooks); e != nil {
						t.Fatal("independent V3 actual ACP:", e)
					}
					if endurance {
						if !terminalVerified || perOwner[target] != 1 || perOwner[1-target] < 2 || perOwner[1-target] >= 256 || confirmations != int(perOwner[0]+perOwner[1]) {
							t.Fatal("elapsed renewals missing", perOwner, confirmations)
						}
						reopened, restored, e := openDesktopMultiPolicyStore(ctx, filepath.Join(root, "state"), filepath.Join(root, "anchor"), route, [32]byte(pin), anchor, clock())
						if e != nil {
							t.Fatal(e)
						}
						for _, row := range restored.Rows {
							if row.GrantDigest != issued[row.Device.ID] || row.Prepared != nil {
								t.Fatal("elapsed source lineage")
							}
							if row.Device.ID == ids[target] && (row.Phase != desktopPolicyRevoked || !row.RevokeIntent) {
								t.Fatal("revoked target restored")
							}
							if row.Device.ID == ids[1-target] && (row.Phase != desktopPolicyRevoking || row.RevokeIntent || row.IssuedUntil != row.EntitlementUntil) {
								t.Fatal("expired sibling restored")
							}
							if allowed, e := reopened.authorizeIntent(ctx, clock(), row.Device); e != nil || allowed {
								t.Fatal("source restored access", e)
							}
						}
						t.Logf("elapsed %ds signed entitlement, target renewals=%d sibling renewals=%d, exact expiry, source reopen denied", elapsedSeconds, perOwner[target], perOwner[1-target])
						return
					}
					if independentRefillLoss || independentRefillBad {
						if len(initialRows) != 2 || confirmations != 0 || terminalVerified {
							t.Fatal("unexpected source mutation after lost refill")
						}
						reopened, restored, e := openDesktopMultiPolicyStore(ctx, filepath.Join(root, "state"), filepath.Join(root, "anchor"), route, [32]byte(pin), anchor, clock())
						if e != nil {
							t.Fatal(e)
						}
						for _, row := range restored.Rows {
							if row.GrantDigest != issued[row.Device.ID] || row.Phase != desktopPolicyRevoking || row.RevokeIntent {
								t.Fatal("old source grant restored after reopen")
							}
							if allowed, e := reopened.authorizeIntent(ctx, clock(), row.Device); e != nil || allowed {
								t.Fatal("old source authority", e)
							}
						}
						if independentRefillBad {
							t.Log("wrong epoch or wrong channel control denied only target; no source mutation; sibling original and fresh stream, 50 exact origins")
						} else {
							t.Log("refill grant deliberately lost after actual credit allocation; target own connection closed and valid initial grant denied, unaffected original and fresh sibling stream, exactly 50 origins")
						}
						return
					}
					if independentFailure != 0 {
						wanted := 1
						if independentFailure == 2 {
							wanted = 2
						}
						if confirmations != wanted || !terminalVerified || terminalRevision != 7 || pendingPin == ([32]byte{}) {
							t.Fatal("pending source callbacks missing", confirmations, terminalRevision)
						}
						for _, row := range state.Rows {
							if row.Device.ID == ids[target] {
								if row.Phase != desktopPolicyRevoked || !row.RevokeIntent || row.GrantDigest != issued[row.Device.ID] {
									t.Fatal("target terminal lineage")
								}
								if independentFailure == 1 && (row.Prepared == nil || row.Prepared.Digest != prepared[row.Device.ID]) {
									t.Fatal("uncertain pair lost")
								}
								if independentFailure == 2 && (row.Prepared != nil || row.PreviousDigest == nil) {
									t.Fatal("committed pair lost")
								}
							} else if row.Device.ID == ids[1-target] && (row.Phase != desktopPolicyRevoking || row.RevokeIntent) {
								t.Fatal("sibling should be quarantined only after source reopen")
							}
							if allowed, e := store.authorizeIntent(ctx, clock(), row.Device); e != nil || allowed {
								t.Fatal("source reopen restored authority", e)
							}
						}
						t.Logf("actual ACP failure %d; signed source expectation reopened before exact terminal CAS; sibling original and new same-peer use proven before source reopen; target not restored", independentFailure)
						return
					}

					if independentCommissioned && (commissionedPolicy == nil || protectedIssuer == nil || protectedIssuer.calls != 4) {
						t.Fatal("real source authority and protected issuer not exclusively exercised")
					}
					if len(cold) > 34 && cold[34] && terminalRevision != 10 {
						t.Fatal("commissioned independent first grants not committed", terminalRevision)
					}
					wantedTerminal := uint64(2+ownerCount) + 2*uint64(ownerCount)*rounds
					if independentCommissioned {
						wantedTerminal += uint64(ownerCount)
					}
					if independentWide {
						wantedTerminal += 2
					}
					for _, count := range perOwner {
						if count != rounds {
							t.Fatal("owner missing renewal", count)
						}
					}
					if len(initialRows) != ownerCount || uint64(confirmations) != uint64(ownerCount)*rounds || !terminalVerified || terminalRevision != wantedTerminal {
						t.Fatal("source callbacks missing", confirmations, terminalVerified)
					}
					state, e = store.observe(ctx, clock())
					if e != nil {
						t.Fatal(e)
					}
					for _, row := range state.Rows {
						if row.GrantDigest != issued[row.Device.ID] || row.Prepared != nil {
							t.Fatal("wrong source lineage")
						}
						if isTarget(ownerIndex(row.Device.ID)) && row.Phase != desktopPolicyRevoked {
							t.Fatal("target not revoked")
						}
						if !isTarget(ownerIndex(row.Device.ID)) && (row.Phase != desktopPolicyIssued || row.effectiveLeaseGeneration() != rounds+1) {
							t.Fatal("sibling source lineage lost")
						}
					}
					reopened, restored, e := openDesktopMultiPolicyStore(ctx, filepath.Join(root, "state"), filepath.Join(root, "anchor"), route, [32]byte(pin), anchor, clock())
					if e != nil {
						t.Fatal(e)
					}
					for _, row := range restored.Rows {
						if row.GrantDigest != issued[row.Device.ID] {
							t.Fatal("digest lost on reopen")
						}
						if isTarget(ownerIndex(row.Device.ID)) && (row.Phase != desktopPolicyRevoked || !row.RevokeIntent) {
							t.Fatal("target restored")
						}
						if !isTarget(ownerIndex(row.Device.ID)) && (row.Phase != desktopPolicyRevoking || row.RevokeIntent) {
							t.Fatal("source reopen failed to quarantine sibling issuance")
						}

						if allowed, e := reopened.authorizeIntent(ctx, clock(), row.Device); e != nil || allowed {
							t.Fatal("reopen granted old authority", e)
						}
					}
					if independentRefill {
						t.Log("mixed epochs: 64 target/63 sibling active, 64 target resets, sibling epoch3 on original channel, 222 unique origin correlations")
					} else if independentStream64 {
						if independentWide {
							t.Log("30 original channels x64=1920 simultaneous app streams; all 192 target streams reset, 1728 sibling originals continue, exactly 1920 unique origin correlations")
						} else {
							t.Log("64 target and 63 sibling simultaneous streams, target 64 resets and sibling 63 originals plus one fresh slot; exactly 128 unique origin correlations")
						}
					}
					t.Logf("actual HTTP2 ACP issuer: %d durable source prepare/confirm (%d per owner), final independent V3 revision %d, signed anchor readback, original QUIC streams and exact terminal source proof; source persisted across reopen", confirmations, rounds, terminalRevision)
					return
				}
				var latePin [32]byte
				var lateConfig sourceV2ExpectationConfig
				lateDir := filepath.Join(root, "v2-expectation")
				if lateV2 {
					if e := CreateLocalOperatorDirectory(lateDir); e != nil {
						t.Fatal(e)
					}
					lateConfig = sourceV2ExpectationConfig{Scope: store.scope, Operator: store.floor.sourceOperator, Profile: store.floor.profile, SourcePin: [32]byte(pin), GatewayPin: gatewayPin, Issuer: [32]byte(issuerPub), Policy: [32]byte(route.Key.PolicyHash), Service: route.Intent.ServiceIdentity}
				}
				var normalIntent wirepeer.RoadmapCompactV3NormalIntent
				var normalPriorDeadline uint64
				renewConfirmed := func(ctx context.Context, id, prior, successor [32]byte, generation uint64, raw []byte) (wirepeer.RoadmapACPCommitOutcome, error) {
					mu.Lock()
					defer mu.Unlock()
					i := ownerIndex(id)
					if i < 0 || prior != issued[id] || successor != prepared[id] {
						return wirepeer.RoadmapACPCommitOutcome{}, ErrBindingMismatch
					}
					proof, e := wirepeer.VerifyRoadmapACPCommitReceipt(raw, gatewayPin, id, prior, successor, generation, [32]byte(requests[i].Key.ProofThumbprint), clock())
					if e != nil {
						return wirepeer.RoadmapACPCommitOutcome{}, e
					}
					if failConfirmation && id == ids[target] {
						if !revokeDuring {
							return wirepeer.RoadmapACPCommitOutcome{}, ErrProviderUnavailable
						}
						// Deterministic adversarial interleaving: the gateway has
						// applied the candidate, but the admin revokes before
						// source confirmation. The uncertain pair must persist.
						at := clock()
						var e error
						state, e = store.observe(ctx, at)
						if e == nil {
							state, e = store.revoke(ctx, state.Revision, at, id)
						}
						if e != nil {
							return wirepeer.RoadmapACPCommitOutcome{}, e
						}
						if _, e = store.confirmSuccessor(ctx, state.Revision, at, id, prior, successor, generation); e == nil {
							return wirepeer.RoadmapACPCommitOutcome{}, ErrInvalidAuthority
						}
						return wirepeer.RoadmapACPCommitOutcome{}, e
					}
					at := clock()
					state, e = store.observe(ctx, at)
					if e != nil {
						return wirepeer.RoadmapACPCommitOutcome{}, e
					}
					if e = syncRetention(ctx); e != nil {
						return wirepeer.RoadmapACPCommitOutcome{}, e
					}
					matching := false
					for _, row := range state.Rows {
						if row.Device.ID == id && row.Prepared != nil && row.GrantDigest == prior && row.Prepared.Digest == successor && row.Prepared.IssuedAt == proof.Body.ACP.IssuedAt && row.Prepared.ExpiresAt == uint64(proof.Body.Deadline) && row.Prepared.Generation == generation+1 {
							matching = true
							if compactReadbackConfirmV3 {
								normalPriorDeadline = row.IssuedUntil
							}
						}
					}
					if !matching {
						return wirepeer.RoadmapACPCommitOutcome{}, ErrBindingMismatch
					}
					if preparedV2 && id == ids[target] {
						latePin, e = store.persistSourceV2Expectation(ctx, lateDir, lateConfig, proof, state.Revision)
						if e != nil {
							return wirepeer.RoadmapACPCommitOutcome{}, e
						}
						return wirepeer.RoadmapACPCommitOutcome{}, wirepeer.ErrRoadmapPreparedV2NoACK
					}
					state, e = store.confirmSuccessor(ctx, state.Revision, at, id, prior, successor, generation)
					if e != nil {
						return wirepeer.RoadmapACPCommitOutcome{}, e
					}
					if e = syncRetention(ctx); e != nil {
						return wirepeer.RoadmapACPCommitOutcome{}, e
					}
					committed := state.Revision
					// Read the independently anchored source ledger, not merely
					// the in-memory CAS result, before signing acknowledgement.
					state, e = store.observe(ctx, at)
					if e != nil || state.Revision != committed {
						return wirepeer.RoadmapACPCommitOutcome{}, ErrBindingMismatch
					}
					for _, row := range state.Rows {
						if row.Device.ID == id && row.Phase == desktopPolicyIssued && row.GrantDigest == successor && row.PreviousDigest != nil && *row.PreviousDigest == prior && row.Prepared == nil && row.effectiveLeaseGeneration() == generation+1 && row.Revision == state.Revision {
							issued[id] = successor
							delete(prepared, id)
							if retentionGate {
								f, e := store.floor.Load(ctx, store.floor.sourceOperator, store.floor.profile)
								if e != nil || f.Generation != state.Revision {
									return wirepeer.RoadmapACPCommitOutcome{}, ErrFloorInvalid
								}
								// Consumer independently holds the latest pin, verifies public
								// evidence for this exact source CAS. Deliberately alter just the
								// target's anchor proof; never inject gateway storage failure.
								tamperedVerified := false
								responder := func(ctx context.Context, ch retentionClockChallenge) (retentionFreshReadback, error) {
									out, e := retention.freshReadback(ctx, ch, retentionClock)
									if e != nil {
										return out, e
									}
									if _, e = verifyRetentionFreshReadback(retentionConfig, f, retained.Pin, ch, out); e != nil {
										return out, e
									}

									if id == ids[target] {
										out.Signature[0] ^= 1
										if _, e := verifyRetentionFreshReadback(retentionConfig, f, retained.Pin, ch, out); !errors.Is(e, ErrFloorInvalid) {
											return out, ErrInvalidAuthority
										}
										tamperedVerified = true

									}
									return out, e
								}
								evidence, e := queryRetentionReadback(ctx, retentionConfig, f, retained.Pin, responder)
								if id == ids[target] {
									if !tamperedVerified || !errors.Is(e, ErrFloorInvalid) {
										return wirepeer.RoadmapACPCommitOutcome{}, ErrInvalidAuthority
									}
									retentionRejected++
									return wirepeer.RoadmapACPCommitOutcome{}, ErrProviderUnavailable
								}
								if e != nil || evidence.SourceRevision != state.Revision || evidence.SourceCheckpoint != f.Checkpoint || evidence.AnchorPin != retained.Pin {
									return wirepeer.RoadmapACPCommitOutcome{}, ErrBindingMismatch
								}
								retentionVerified++
							}
							if lateV2 && id == ids[target] {
								latePin, e = store.persistSourceV2Expectation(ctx, lateDir, lateConfig, proof, state.Revision)
								if e != nil {
									return wirepeer.RoadmapACPCommitOutcome{}, e
								}
							}
							if gatewayAnchorV2 && id == ids[target] {
								gatewayTargetRevision = uint64(state.Revision)
							}
							signed, e := wirepeer.SignRoadmapACPCommitOutcome(proof, uint64(state.Revision), anchor)
							if e == nil && gatewayAnchorV2 {
								retainedACK[signed.SourceRevision] = signed
							}
							return signed, e
						}
					}
					return wirepeer.RoadmapACPCommitOutcome{}, ErrBindingMismatch
				}
				hooks := wirepeer.RoadmapACPRenewalHooks{Issue: renewIssue, Confirmed: renewConfirmed, ExpectFailedTarget: failConfirmation || committedFault, FailCommitTarget: commitFault, ColdJournalPolicy: [32]byte(route.Key.PolicyHash), FailJournalTarget: journalFault, SourceCommitPin: [32]byte(pin), VerifyCommitRecovery: func(ctx context.Context, r wirepeer.RoadmapACPCommitRecoveryContext, expected []wirepeer.RoadmapACPCommitRecovered) error {
					if r.SourcePin != [32]byte(pin) || r.Anchor.ReceiptPin != gatewayPin {
						return ErrBindingMismatch
					}
					if e := exerciseRoadmapCommitRecoveryProcess(ctx, r, expected); e != nil {
						return e
					}
					latestCommitRecovery = r
					return nil
				}, ReceiptSignerPin: gatewayPin, OpenReceiptSigner: openGateway}
				var verifiedProcess bool
				if protectedHooks.OpenReceiptSigner != nil {
					hooks.OpenReceiptSigner = protectedHooks.OpenReceiptSigner
					hooks.ReceiptSignerPin = protectedHooks.ReceiptSignerPin
				}
				if failConfirmation || committedFault {
					if e := os.Mkdir(withdrawalOutcomeDir, 0700); e != nil {
						t.Fatal(e)
					}
					verifier := exerciseRoadmapReceiptRecoveryProcess
					if protectedHooks.VerifyRecovery != nil {
						verifier = protectedHooks.VerifyRecovery
					}
					hooks.VerifyRecovery = func(ctx context.Context, recovery wirepeer.RoadmapACPRecoveryContext) error {
						d := recovery.Decision
						if recovery.Pin != gatewayPin || d.Owner != ids[target] || sha256.Sum256(d.Request.Proof[:]) != [32]byte(requests[target].Key.ProofThumbprint) || d.Request.Previous != [32]byte(lastRenew[target].PreviousGrant) || d.Deadline <= 0 {
							return ErrBindingMismatch
						}
						if err := verifier(ctx, recovery); err != nil {
							return err
						}
						receipt, e := wirepeer.ReadRoadmapACPRecovery(recovery)
						if e != nil {
							return e
						}
						recoveredReceipt, recoveredGatewayPin = receipt, gatewayPin
						recoveredReceiptDir = recovery.ReceiptDir
						verifiedProcess = true
						recoveredIssuedAt, recoveredDeadline = d.IssuedAt, uint64(d.Deadline)
						return nil
					}
				}
				if failConfirmation || committedFault {
					hooks.WithdrawalConfirmed = func(ctx context.Context, id, prior, successor [32]byte, generation uint64) error {
						mu.Lock()
						defer mu.Unlock()
						if !verifiedProcess || id != ids[target] || prior != [32]byte(lastRenew[target].PreviousGrant) || generation != 1 {
							return ErrBindingMismatch
						}
						if committedFault {
							if successor != issued[id] || prepared[id] != ([32]byte{}) {
								return ErrBindingMismatch
							}
						} else if prior != issued[id] || successor != prepared[id] {
							return ErrBindingMismatch
						}
						recoveredOwner, recoveredPrior, recoveredSuccessor, recoveredGeneration = id, prior, successor, generation
						if !revokeDuring {
							return nil
						} // simulate source receipt delivery after reopen
						at := clock()
						var e error
						state, e = store.observe(ctx, at)
						if e != nil {
							return e
						}
						state, e = store.confirmRenewalWithdrawal(ctx, state.Revision, at, id, prior, successor, generation)
						if e != nil {
							return e
						}
						if e = persistRoadmapSourceWithdrawal(ctx, store, state, at, withdrawalOutcomeDir, recoveredReceipt, "prepared", recoveredGatewayPin, [32]byte(pin), anchor, &sourceWithdrawalExpected); e != nil {
							return e
						}
						if _, e = store.confirmRenewalWithdrawal(ctx, state.Revision, at, id, prior, successor, generation); e == nil {
							return ErrInvalidAuthority
						}
						return nil
					}
				}
				hooks.OutsideConfirmationV2 = outsideV2
				hooks.CompactEvidenceV3 = compactEvidenceV3
				if compactThreeV3 {
					hooks.CompactRoundsV3 = 3
				}
				if compactFourthV3 {
					hooks.CompactRoundsV3 = 4
				}
				hooks.CompactPromotionFaultV3 = compactPromotionFaultV3
				hooks.CompactAdmissionV3 = compactAdmissionV3
				hooks.CompactAdmissionFaultV3 = compactAdmissionFaultV3
				if compactPromotionV3 {
					var compactHead, compactProfile [32]byte
					var compactRev uint64
					var compactState wirepeer.RoadmapCompactV3Reservations
					var afterRetirement wirepeer.RoadmapCompactV3Reservations
					var compactFaultRejected bool
					var normalCAS sourceV3CAS
					var normalCASPin [32]byte
					var normalPriorGateway wirepeer.RoadmapCompactV3RecoveryContext
					var unifiedLost, normalLost, normalRecovered, normalStorageRefused bool
					normalDir := filepath.Join(root, "compact-v3-normal-source")
					if compactReadbackConfirmV3 {
						if e := CreateLocalOperatorDirectory(normalDir); e != nil {
							t.Fatal(e)
						}
					}
					normalConfirmed := 0
					var retirePreparedPin [32]byte
					var pendingRecordPin, pendingOwner [32]byte
					var sourceCAS sourceV3CAS
					var sourceCASPin [32]byte
					var sourceCASRef sourceV3CASRef
					casDir := filepath.Join(root, "compact-v3-source-cas")
					headOf := func(pin [32]byte, st wirepeer.RoadmapCompactV3Reservations) sourceV3CASHead {
						raw, _ := json.Marshal(st)
						return sourceV3CASHead{Pin: pin, State: sha256.Sum256(raw), Revision: st.Revision}
					}
					confirmCAS := func(ctx context.Context, record sourceV3PreparedRecord, st wirepeer.RoadmapCompactV3Reservations) error {
						return store.withStateLock(ctx, func() error {
							if e := store.checkSourceV3PreparedRow(ctx, record.Body); e != nil {
								return e
							}
							pin, e := sourceCAS.confirm(ctx, sourceCASPin, sourceCASRef, headOf(record.Body.Candidate, st))
							if e != nil {
								return e
							}
							sourceCASPin = pin
							return nil
						})
					}
					var lostConfirmObserved bool
					var pendingStorageRejected bool
					pendingDir := filepath.Join(root, "compact-v3-prepared-source")
					if compactLostConfirmV3 {
						if e := CreateLocalOperatorDirectory(pendingDir); e != nil {
							t.Fatal(e)
						}
						if e := CreateLocalOperatorDirectory(casDir); e != nil {
							t.Fatal(e)
						}
					}

					var retirePreparedState wirepeer.RoadmapCompactV3Reservations
					var issuedRetirement wirepeer.RoadmapCompactV3RetirementProof
					var refusedRetirement bool
					var confirmedRetirementProofs [2]wirepeer.RoadmapCompactV3RetirementProof

					// Same-host source-side role only. The independent head
					// is held here, the gateway never receives retentionKey.
					hooks.CompactAnchorV3 = func(ctx context.Context, p wirepeer.RoadmapCompactV3Profile, r wirepeer.RoadmapCompactV3AnchorRequest) ([]byte, error) {
						mu.Lock()
						defer mu.Unlock()
						if pendingRecordPin != ([32]byte{}) || retirePreparedPin != ([32]byte{}) || ctx.Err() != nil || p.Scope != retentionConfig.Scope || p.SourceOperator != retentionConfig.SourceOperator || p.SourceProfile != retentionConfig.Profile || p.Source != retentionConfig.SourcePin || p.Anchor != retentionConfig.AnchorPin || p.Clock != retentionConfig.ClockPin || p.Gateway != gatewayPin || p.Issuer != [32]byte(issuerPub) || p.Policy != [32]byte(route.Key.PolicyHash) || p.Service != route.Intent.ServiceIdentity || p.OwnerCount != 2 {
							return nil, ErrBindingMismatch
						}
						if !((p.Owners[0] == ids[0] && p.Owners[1] == ids[1]) || (p.Owners[0] == ids[1] && p.Owners[1] == ids[0])) {
							return nil, ErrBindingMismatch
						}
						var installKnown bool
						for _, ack := range retainedACK {
							if ack.Proof.Body.Request.Installation == p.Installation {
								installKnown = true
							}
						}
						if !installKnown {
							return nil, ErrBindingMismatch
						}
						pin, e := wirepeer.RoadmapCompactV3ProfilePin(p)
						if e != nil || (compactRev != 0 && pin != compactProfile) {
							return nil, ErrBindingMismatch
						}
						proposed, e := wirepeer.VerifyRoadmapCompactV3AnchorRequest(p, r, compactHead, compactRev)
						if e != nil {
							return nil, e
						}
						if proposed.Replay != compactState.Replay || proposed.RetirementSourceFloor != compactState.RetirementSourceFloor || proposed.RetirementClockFloor != compactState.RetirementClockFloor {
							return nil, ErrBindingMismatch
						}
						if compactPromotionFaultV3 && !compactFaultRejected {
							for i := 0; i < int(p.OwnerCount); i++ {
								row := proposed.Owners[i]
								if row.Owner == ids[target] && row.Lineage.Current != ([32]byte{}) && row.Lineage.Current == issued[ids[target]] && row.Latest.Reference != ([32]byte{}) && row.Pending.Reference == ([32]byte{}) {
									compactFaultRejected = true
									return nil, ErrProviderUnavailable
								}
							}
						}
						raw, e := wirepeer.SignRoadmapCompactV3AnchorRequest(p, r, compactHead, compactRev, retentionKey)
						if e == nil && compactReadbackConfirmV3 {
							if normalCASPin == ([32]byte{}) {
								normalCAS = sourceV3CAS{dir: normalDir, profile: pin, source: p.Source, signer: store.signer}
							}
							// Exact independently retained ACK+clock and prior source row
							// derive a candidate, never accept arbitrary signed gateway state.
							wrong := normalIntent
							wrong.ACK.Signature[0] ^= 1
							var recovery []wirepeer.RoadmapCompactV3RecoveryContext
							if compactUnifiedV3 && compactRev != 0 {
								recovery = append(recovery, normalPriorGateway)
								if compactState.Replay.Count != 0 {
									if _, _, e := wirepeer.PreviewRoadmapCompactV3Normal(p, compactState, normalIntent); e == nil {
										return nil, ErrInvalidAuthority
									}
									wrong := normalPriorGateway
									wrong.Expected[0] ^= 1
									if _, _, e := wirepeer.PreviewRoadmapCompactV3Normal(p, compactState, normalIntent, wrong); e == nil {
										return nil, ErrInvalidAuthority
									}
									wrong = normalPriorGateway
									wrong.CheckpointDir = filepath.Join(root, "missing-replay")
									if _, _, e := wirepeer.PreviewRoadmapCompactV3Normal(p, compactState, normalIntent, wrong); e == nil {
										return nil, ErrInvalidAuthority
									}
								}
							}
							if _, _, e := store.prepareSourceV3Normal(ctx, normalCAS, normalCASPin, p, compactState, compactHead, r, raw, wrong, recovery...); e == nil {
								return nil, ErrInvalidAuthority
							}
							if compactUnifiedV3 && !normalStorageRefused && compactRev == 1 {
								bad := normalCAS
								bad.dir = filepath.Join(normalDir, "absent")
								before := normalCASPin
								if _, _, e := store.prepareSourceV3Normal(ctx, bad, before, p, compactState, compactHead, r, raw, normalIntent, recovery...); e == nil {
									return nil, ErrInvalidAuthority
								}
								current, e := normalCAS.read(before)
								if e != nil || current.Body.Accepted != normalV3Head(compactHead, compactState) || current.Body.PendingSlot != 0 {
									return nil, ErrFloorInvalid
								}
								normalStorageRefused = true
							}
							nextCAS, ref, e := store.prepareSourceV3Normal(ctx, normalCAS, normalCASPin, p, compactState, compactHead, r, raw, normalIntent, recovery...)
							if e != nil {
								return nil, e
							}
							normalCASPin = nextCAS
							pending, e := normalCAS.read(normalCASPin)
							if e != nil || pending.Body.Pending != ref || pending.Body.Accepted != normalV3Head(compactHead, compactState) {
								return nil, ErrFloorInvalid
							}
							return raw, nil
						}
						if e == nil {
							compactProfile = pin
							compactHead = sha256.Sum256(raw)
							compactRev = r.Anchor.Revision
							compactState = proposed
						}
						return raw, e
					}
					if compactReadbackConfirmV3 {
						hooks.ConfirmCompactAnchorV3 = func(ctx context.Context, prior, next wirepeer.RoadmapCompactV3RecoveryContext, st wirepeer.RoadmapCompactV3Reservations) error {
							mu.Lock()
							defer mu.Unlock()
							if prior.Expected != compactHead || ctx.Err() != nil || normalCASPin == ([32]byte{}) {
								return ErrBindingMismatch
							}
							public := normalCAS
							public.signer = nil
							journal, e := public.read(normalCASPin)
							if e != nil || journal.Body.Accepted != normalV3Head(compactHead, compactState) || journal.Body.Pending.Candidate != normalV3Head(next.Expected, st) {
								return ErrFloorInvalid
							}
							// Clear previously retained callback evidence before the
							// source reads the exact signed pending slot.
							saved := normalIntent
							normalIntent = wirepeer.RoadmapCompactV3NormalIntent{}
							// Independently expected source CAS pin, prior and candidate
							// are all required; failed confirms cannot advance the source.
							bad := next
							bad.Expected[0] ^= 1
							if _, e = store.confirmSourceV3Normal(ctx, normalCAS, normalCASPin, prior, bad, st); e == nil {
								return ErrInvalidAuthority
							}
							bad = prior
							bad.Expected[0] ^= 1
							if _, e = store.confirmSourceV3Normal(ctx, normalCAS, normalCASPin, bad, next, st); e == nil {
								return ErrInvalidAuthority
							}
							badPin := normalCASPin
							badPin[0] ^= 1
							if _, e = store.confirmSourceV3Normal(ctx, normalCAS, badPin, prior, next, st); e == nil {
								return ErrInvalidAuthority
							}
							badSt := st
							badSt.Revision++
							if _, e = store.confirmSourceV3Normal(ctx, normalCAS, normalCASPin, prior, next, badSt); e == nil {
								return ErrInvalidAuthority
							}
							if current, e := public.read(normalCASPin); e != nil || current != journal {
								return ErrFloorInvalid
							}
							if compactUnifiedV3 && !normalLost && st.Revision == 3 {
								normalLost = true
								// Actual gateway publication already occurred; source
								// retains only the independently pinned durable intent.
								return ErrProviderUnavailable
							}
							pin, e := store.confirmSourceV3Normal(ctx, normalCAS, normalCASPin, prior, next, st)
							normalIntent = saved // same actual ACK used for reserve/promote
							if e != nil {
								return e
							}
							normalCASPin = pin
							accepted, e := public.read(pin)
							if e != nil || accepted.Body.Accepted != normalV3Head(next.Expected, st) || accepted.Body.PendingSlot != 0 {
								return ErrFloorInvalid
							}
							compactProfile = st.Profile
							compactHead = next.Expected
							compactRev = st.Revision
							compactState = st
							normalPriorGateway = next
							normalConfirmed++
							return nil
						}
						if compactUnifiedV3 {
							hooks.RecoverCompactAnchorV3 = func(ctx context.Context, old wirepeer.RoadmapCompactV3RecoveryContext) ([32]byte, error) {
								mu.Lock()
								defer mu.Unlock()
								var zero [32]byte
								if !normalLost || normalRecovered || !normalStorageRefused || compactRev != 2 || old.Expected != compactHead || normalIntent.ACK.SourceRevision != 0 {
									return zero, ErrBindingMismatch
								}
								public := normalCAS
								public.signer = nil
								candidate, st, pending, e := verifySourceV3NormalRecovery(public, normalCASPin, old)
								if e != nil || !pending || st.Revision != 3 {
									return zero, ErrFloorInvalid
								}
								bad := old
								bad.Expected[0] ^= 1
								if _, _, _, e = verifySourceV3NormalRecovery(public, normalCASPin, bad); e == nil {
									return zero, ErrInvalidAuthority
								}
								badPin := normalCASPin
								badPin[0] ^= 1
								if _, _, _, e = verifySourceV3NormalRecovery(public, badPin, old); e == nil {
									return zero, ErrInvalidAuthority
								}
								if e = exerciseCompactV3NormalPublic(ctx, compactNormalPublicInput{Dir: normalDir, Pin: normalCASPin, Gateway: candidate, State: st, Old: &old}); e != nil {
									return zero, e
								}
								accepted, next, got, e := store.recoverSourceV3Normal(ctx, normalCAS, normalCASPin, old)
								if e != nil || next != candidate || got != st {
									return zero, ErrFloorInvalid
								}
								again, reread, repeat, e := store.recoverSourceV3Normal(ctx, normalCAS, accepted, old)
								if e != nil || again != accepted || reread != next || repeat != st {
									return zero, ErrFloorInvalid
								}
								normalCASPin = accepted
								normalPriorGateway = next
								compactProfile = st.Profile
								compactHead = next.Expected
								compactRev = st.Revision
								compactState = st
								normalConfirmed++
								normalRecovered = true
								t.Log("actual normal promotion lost confirm: source pending record recovered before activation; public child and exact repeat")
								return compactHead, nil
							}
						}
					}
					if compactRetireV3 {
						hooks.CompactRetirementV3 = &wirepeer.RoadmapCompactV3RetirementHooks{
							RefuseFirst: true,
							Issue: func(ctx context.Context, x wirepeer.RoadmapCompactV3RetirementContext) ([]byte, wirepeer.RoadmapCompactV3RetirementProof, error) {
								mu.Lock()
								defer mu.Unlock()
								var zero wirepeer.RoadmapCompactV3RetirementProof
								if pendingRecordPin != ([32]byte{}) || retirePreparedPin != ([32]byte{}) || x.Gateway.Expected != compactHead || x.Source.Pin != retained.Pin || x.Gateway.Profile.Source != retentionConfig.SourcePin || x.Challenge.Nonce == ([32]byte{}) {
									return nil, zero, ErrBindingMismatch
								}
								ch := retentionClockChallenge{Scope: x.Challenge.Scope, PriorPin: x.Challenge.PriorPin, Nonce: x.Challenge.Nonce, SourceRevision: AuthorityGeneration(x.Challenge.SourceRevision), SourceCheckpoint: CheckpointDigest(x.Challenge.SourceCheckpoint)}
								read, e := retention.freshReadback(ctx, ch, retentionClock)
								if e != nil {
									return nil, zero, e
								}
								raw, e := json.Marshal(read)
								if e != nil {
									return nil, zero, e
								}
								proof, e := store.signCompactV3Retirement(ctx, x, raw, compactHead, retained.Pin)
								if e == nil {
									issuedRetirement = proof
								}
								return raw, proof, e
							},
							Prepare: func(ctx context.Context, x wirepeer.RoadmapCompactV3RetirementContext, raw []byte, proof wirepeer.RoadmapCompactV3RetirementProof, r wirepeer.RoadmapCompactV3AnchorRequest) ([]byte, error) {
								mu.Lock()
								defer mu.Unlock()
								if ctx.Err() != nil || retirePreparedPin != ([32]byte{}) || x.Gateway.Expected != compactHead || x.Source.Pin != retained.Pin || proof != issuedRetirement {
									return nil, ErrBindingMismatch
								}
								f, e := store.floor.Load(ctx, store.floor.sourceOperator, store.floor.profile)
								if e != nil || uint64(f.Generation) != proof.Body.SourceRevision || [32]byte(f.Checkpoint) != proof.Body.SourceCheckpoint {
									return nil, ErrFloorInvalid
								}
								want, e := wirepeer.PreviewRoadmapCompactV3Retirement(x, raw, proof)
								if e != nil {
									return nil, e
								}
								got, e := wirepeer.VerifyRoadmapCompactV3AnchorRequest(x.Gateway.Profile, r, compactHead, compactRev)
								if e != nil || got != want || got.Replay.Count != uint32(retireConfirmed+1) {
									return nil, ErrBindingMismatch
								}
								if !refusedRetirement {
									refusedRetirement = true
									if compactUnifiedV3 {
										sig, e := wirepeer.SignRoadmapCompactV3AnchorRequest(x.Gateway.Profile, r, compactHead, compactRev, retentionKey)
										if e != nil {
											return nil, e
										}
										bad := normalCAS
										bad.dir = filepath.Join(normalDir, "absent")
										before := normalCASPin
										if _, e = store.prepareSourceV3RetireCAS(ctx, bad, before, x, raw, proof, r, sig); e == nil {
											return nil, ErrInvalidAuthority
										}
										current, e := normalCAS.read(before)
										if e != nil || current.Body.PendingSlot != 0 || current.Body.Accepted != normalV3Head(compactHead, compactState) {
											return nil, ErrFloorInvalid
										}
										pendingStorageRejected = true
									}
									if compactLostConfirmV3 {
										// Genuine proposal and valid candidate signature,
										// but source-owned pending storage is unavailable.
										// Never return a signature without durable expectation.
										candidate, e := wirepeer.SignRoadmapCompactV3AnchorRequest(x.Gateway.Profile, r, compactHead, compactRev, retentionKey)
										if e != nil {
											return nil, e
										}
										pin, e := store.persistSourceV3Prepared(ctx, filepath.Join(pendingDir, "absent"), x, raw, proof, r, candidate, compactHead, retained.Pin, compactRev)
										if e == nil || pin != ([32]byte{}) {
											return nil, ErrInvalidAuthority
										}
										pendingStorageRejected = true
									}
									return nil, ErrProviderUnavailable
								}
								sig, e := wirepeer.SignRoadmapCompactV3AnchorRequest(x.Gateway.Profile, r, compactHead, compactRev, retentionKey)
								if e != nil {
									return nil, e
								}
								// Prepare candidate only, retain old expected pin until
								// durable readback and confirmation.
								if compactUnifiedV3 {
									next, e := store.prepareSourceV3RetireCAS(ctx, normalCAS, normalCASPin, x, raw, proof, r, sig)
									if e != nil {
										return nil, e
									}
									normalCASPin = next
									if _, _, e = verifySourceV3RetireCAS(normalCAS, next, x.Gateway); e == nil {
										return nil, ErrInvalidAuthority
									}
								}
								if compactLostConfirmV3 {
									pendingRecordPin, e = store.persistSourceV3Prepared(ctx, pendingDir, x, raw, proof, r, sig, compactHead, retained.Pin, compactRev)
									if e != nil {
										return nil, e
									}
									pendingOwner = x.Owner
									// First retirement bootstraps only from actual verified
									// prior gateway head; later retirements CAS that exact state.
									if sourceCASPin == ([32]byte{}) {
										priorState, e := wirepeer.ReadRoadmapCompactV3Promotion(x.Gateway)
										if e != nil || priorState != compactState {
											return nil, ErrBindingMismatch
										}
										sourceCAS = sourceV3CAS{dir: casDir, profile: compactProfile, source: x.Gateway.Profile.Source, signer: store.signer}
										sourceCASPin, e = sourceCAS.init(ctx, headOf(compactHead, priorState))
										if e != nil {
											return nil, e
										}
									}
									sourceState, e := sourceCAS.read(sourceCASPin)
									if e != nil || sourceState.Body.Accepted != headOf(compactHead, compactState) {
										return nil, ErrFloorInvalid
									}
									preparedRaw, found, e := readEnrollmentStateBlob(sourceV3PreparedPath(pendingDir, pendingOwner))
									if e != nil || !found || sha256.Sum256(preparedRaw) != pendingRecordPin {
										return nil, ErrFloorInvalid
									}
									sourceCASRef = sourceV3CASRef{Owner: pendingOwner, Record: pendingRecordPin, Candidate: headOf(sha256.Sum256(sig), want)}
									priorSourceCAS := sourceCASPin
									nextSourceCAS, e := sourceCAS.prepare(ctx, priorSourceCAS, sourceCASRef, preparedRaw)
									if e != nil {
										return nil, e
									}
									sourceCASPin = nextSourceCAS
									if _, e = sourceCAS.read(priorSourceCAS); e == nil {
										return nil, ErrInvalidAuthority
									}
									// Exact prepared record exists, but candidate is
									// not published yet; it must not be recoverable.
									if _, _, e = verifySourceV3PreparedPublished(pendingDir, x.Gateway, pendingOwner, retained.Pin, pendingRecordPin, compactRev); e == nil {
										return nil, ErrInvalidAuthority
									}
								}
								retirePreparedPin = sha256.Sum256(sig)
								retirePreparedState = want
								return sig, nil
							},
							Confirm: func(ctx context.Context, r wirepeer.RoadmapCompactV3RecoveryContext, st wirepeer.RoadmapCompactV3Reservations) error {
								mu.Lock()
								defer mu.Unlock()
								if ctx.Err() != nil || !refusedRetirement || retirePreparedPin == ([32]byte{}) || r.Expected != retirePreparedPin || st != retirePreparedState || st.Revision != compactRev+1 || retireConfirmed >= len(confirmedRetirementProofs) {
									return ErrBindingMismatch
								}
								f, err := store.floor.Load(ctx, store.floor.sourceOperator, store.floor.profile)
								if err != nil || uint64(f.Generation) != issuedRetirement.Body.SourceRevision || [32]byte(f.Checkpoint) != issuedRetirement.Body.SourceCheckpoint || retained.Pin != issuedRetirement.Body.SourceHead {
									return ErrFloorInvalid
								}
								got, e := wirepeer.ReadRoadmapCompactV3Promotion(r)
								if e != nil || got != st {
									return ErrBindingMismatch
								}
								if compactUnifiedV3 {
									old := r
									old.Expected = compactHead
									if !unifiedLost {
										unifiedLost = true
										retirePreparedPin = [32]byte{}
										retirePreparedState = wirepeer.RoadmapCompactV3Reservations{}
										issuedRetirement = wirepeer.RoadmapCompactV3RetirementProof{}
										return ErrProviderUnavailable
									}
									next, record, recovered, e := store.confirmSourceV3RetireCAS(ctx, normalCAS, normalCASPin, old)
									if e != nil || recovered != st || record.Body.Candidate != r.Expected {
										return ErrBindingMismatch
									}
									normalCASPin = next
									normalPriorGateway = r
								}
								if compactLostConfirmV3 && !lostConfirmObserved {
									// Real candidate is already durable. Lose the source
									// confirmation BEFORE accepting its new head.
									if pendingRecordPin == ([32]byte{}) || pendingOwner != issuedRetirement.Body.Owner {
										return ErrBindingMismatch
									}
									lostConfirmObserved = true
									retirePreparedPin = [32]byte{}
									retirePreparedState = wirepeer.RoadmapCompactV3Reservations{}
									issuedRetirement = wirepeer.RoadmapCompactV3RetirementProof{}
									return ErrProviderUnavailable
								}
								if compactLostConfirmV3 {
									old := r
									old.Expected = compactHead
									record, recovered, e := store.recoverSourceV3Prepared(ctx, pendingDir, old, pendingOwner, retained.Pin, pendingRecordPin, compactRev)
									if e != nil || recovered != st || record.Body.Candidate != r.Expected {
										return ErrBindingMismatch
									}
									if e = confirmCAS(ctx, record, recovered); e != nil {
										return e
									}
									pendingRecordPin, pendingOwner = [32]byte{}, [32]byte{}
								}
								// Only the exact independently checked durable publication
								// advances source's expected head.
								confirmedRetirementProofs[retireConfirmed] = issuedRetirement
								retireConfirmed++
								compactHead, compactRev = r.Expected, st.Revision
								compactState = st
								if retireConfirmed == 2 {
									afterRetirement = st
								}
								retirePreparedPin = [32]byte{}
								retirePreparedState = wirepeer.RoadmapCompactV3Reservations{}
								return nil
							},
							Verify: func(ctx context.Context, r wirepeer.RoadmapCompactV3RecoveryContext, st wirepeer.RoadmapCompactV3Reservations) error {
								mu.Lock()
								ok := retireConfirmed == 2 && refusedRetirement && retirePreparedPin == ([32]byte{}) && r.Expected == compactHead && st.Revision == 15 && st.Replay.Count == 2 && confirmedRetirementProofs[0].Body.Owner == ids[target] && confirmedRetirementProofs[1].Body.Owner == ids[1-target]
								mu.Unlock()
								if !ok {
									return ErrBindingMismatch
								}
								if compactUnifiedV3 {
									public := normalCAS
									public.signer = nil
									rec, e := public.read(normalCASPin)
									if e != nil || !unifiedLost || !pendingStorageRejected || rec.Body.Sequence != 30 || rec.Body.Accepted != normalV3Head(r.Expected, st) || rec.Body.PendingSlot != 0 {
										return ErrFloorInvalid
									}
									t.Log("one bounded source journal covers genesis, 12 normal transitions, two retirements including lost confirmation")
								}
								if compactLostConfirmV3 {
									publicCAS := sourceV3CAS{dir: casDir, profile: compactProfile, source: r.Profile.Source}
									signed, e := publicCAS.read(sourceCASPin)
									if e != nil || signed.Body.Sequence != 5 || signed.Body.Accepted != headOf(r.Expected, st) ||
										signed.Body.PendingSlot != 0 || signed.Body.Last != sourceCASRef || signed.Body.LastSlot != 2 {
										return ErrFloorInvalid
									}
									t.Log("durable source accepted-head confirmed twice; two fixed slots, no pending")
								}
								if e := exerciseCompactV3PromotionPublic(ctx, r, st); e != nil {
									return e
								}
								t.Log("actual authenticated retirements confirmed on signed checkpoint revision15; independent source refused first exact proposal, old head preserved, no grant restoration")
								return nil
							},
						}
					}
					if compactUnifiedV3 {
						hooks.CompactRetirementV3.Recover = func(ctx context.Context, old wirepeer.RoadmapCompactV3RecoveryContext) ([32]byte, error) {
							mu.Lock()
							defer mu.Unlock()
							var z [32]byte
							if !unifiedLost || !pendingStorageRejected || retireConfirmed != 0 || old.Expected != compactHead || retirePreparedPin != z || issuedRetirement != (wirepeer.RoadmapCompactV3RetirementProof{}) {
								return z, ErrBindingMismatch
							}
							public := normalCAS
							public.signer = nil
							record, retired, e := verifySourceV3RetireCAS(public, normalCASPin, old)
							if e != nil {
								return z, e
							}
							candidate := old
							candidate.Expected = record.Body.Candidate
							if e = exerciseCompactV3NormalPublic(ctx, compactNormalPublicInput{Dir: normalDir, Pin: normalCASPin, Gateway: candidate, State: retired, Old: &old, Retire: true}); e != nil {
								return z, e
							}
							bad := old
							bad.Expected[0] ^= 1
							if _, _, e := verifySourceV3RetireCAS(public, normalCASPin, bad); e == nil {
								return z, ErrInvalidAuthority
							}
							badPin := normalCASPin
							badPin[0] ^= 1
							if _, _, e := verifySourceV3RetireCAS(public, badPin, old); e == nil {
								return z, ErrInvalidAuthority
							}
							next, record, st, e := store.confirmSourceV3RetireCAS(ctx, normalCAS, normalCASPin, old)
							if e != nil {
								return z, e
							}
							normalCASPin = next
							compactHead, compactRev, compactState = record.Body.Candidate, st.Revision, st
							normalPriorGateway = old
							normalPriorGateway.Expected = compactHead
							confirmedRetirementProofs[0] = record.Body.Proof
							retireConfirmed++
							return compactHead, nil
						}
					}
					if compactLostConfirmV3 {
						hooks.CompactRetirementV3.Recover = func(ctx context.Context, old wirepeer.RoadmapCompactV3RecoveryContext) ([32]byte, error) {
							mu.Lock()
							defer mu.Unlock()
							var zero [32]byte
							if !lostConfirmObserved || !pendingStorageRejected || lostRecovered || old.Expected != compactHead || retireConfirmed != 0 || pendingRecordPin == zero ||
								retirePreparedPin != zero || retirePreparedState != (wirepeer.RoadmapCompactV3Reservations{}) || issuedRetirement != (wirepeer.RoadmapCompactV3RetirementProof{}) {
								return zero, ErrBindingMismatch
							}
							if _, e := wirepeer.ReadRoadmapCompactV3Promotion(old); e == nil {
								return zero, ErrInvalidAuthority
							}
							in := compactPendingPublicInput{Dir: pendingDir, Old: old, Owner: pendingOwner, SourceHead: retained.Pin, Pending: pendingRecordPin, PriorRevision: compactRev, CASDir: casDir, CASPin: sourceCASPin}
							// Public-only reopen before recovery has no signer.
							publicCAS := sourceV3CAS{dir: casDir, profile: compactProfile, source: old.Profile.Source}
							signedState, e := publicCAS.read(sourceCASPin)
							if e != nil || signedState.Body.Pending != sourceCASRef || signedState.Body.Accepted != headOf(compactHead, compactState) {
								return zero, ErrFloorInvalid
							}
							deny := func(input compactPendingPublicInput) error {
								if _, _, e := verifySourceV3PreparedPublished(input.Dir, input.Old, input.Owner, input.SourceHead, input.Pending, input.PriorRevision); e == nil {
									return ErrInvalidAuthority
								}
								return nil
							}
							for _, mutate := range []func(*compactPendingPublicInput){
								func(q *compactPendingPublicInput) { q.Pending[0] ^= 1 },
								func(q *compactPendingPublicInput) { q.SourceHead[0] ^= 1 },
								func(q *compactPendingPublicInput) { q.Old.Expected[0] ^= 1 },
								func(q *compactPendingPublicInput) { q.Old.Profile.Policy[0] ^= 1 },
								func(q *compactPendingPublicInput) { q.Old.Profile.Gateway[0] ^= 1 },
								func(q *compactPendingPublicInput) { q.Old.Profile.Source[0] ^= 1 },
								func(q *compactPendingPublicInput) { q.Owner = ids[1-target] },
								func(q *compactPendingPublicInput) { q.PriorRevision-- },
								func(q *compactPendingPublicInput) { q.Dir = filepath.Join(pendingDir, "absent") },
								func(q *compactPendingPublicInput) {
									q.Old.CheckpointDir = filepath.Join(root, "absent-gateway-checkpoint")
								},
								func(q *compactPendingPublicInput) { q.Old.AnchorDir = filepath.Join(root, "absent-gateway-anchor") },
							} {
								bad := in
								mutate(&bad)
								if e := deny(bad); e != nil {
									return zero, e
								}
							}
							original, found, e := readEnrollmentStateBlob(sourceV3PreparedPath(pendingDir, pendingOwner))
							if e != nil || !found {
								return zero, ErrFloorInvalid
							}
							for j, mode := range []string{"tamper", "truncate", "symlink"} {
								dir := filepath.Join(root, fmt.Sprintf("prepared-v3-negative-%d", j))
								if e = CreateLocalOperatorDirectory(dir); e != nil {
									return zero, e
								}
								bad := in
								bad.Dir = dir
								copyRaw := bytes.Clone(original)
								switch mode {
								case "tamper":
									copyRaw[len(copyRaw)/2] ^= 1
								case "truncate":
									copyRaw = copyRaw[:len(copyRaw)-1]
								case "symlink":
									if e = os.Symlink(sourceV3PreparedPath(pendingDir, pendingOwner), sourceV3PreparedPath(dir, pendingOwner)); e != nil {
										if goruntime.GOOS == "windows" {
											continue
										}
										return zero, e
									}
								}
								if mode != "symlink" {
									if e = writeEnrollmentStateIntegrityBlobAtomically(sourceV3PreparedPath(dir, pendingOwner), copyRaw); e != nil {
										return zero, e
									}
								}
								if e = deny(bad); e != nil {
									return zero, e
								}
								if mode != "symlink" {
									bad.Pending = sha256.Sum256(copyRaw)
									if e = deny(bad); e != nil {
										return zero, e
									}
								}
							}
							if e = exerciseCompactPendingPublic(ctx, in); e != nil {
								return zero, e
							}
							record, st, e := store.recoverSourceV3Prepared(ctx, pendingDir, old, pendingOwner, retained.Pin, pendingRecordPin, compactRev)
							if e != nil {
								return zero, e
							}
							// Repeated exact recovery is read-only and changes no
							// gateway revision or source record. Advance the accepted
							// source pin once, only after this verified readback.
							again, repeat, e := store.recoverSourceV3Prepared(ctx, pendingDir, old, pendingOwner, retained.Pin, pendingRecordPin, compactRev)
							if e != nil || repeat != st || again.Body.Candidate != record.Body.Candidate {
								return zero, ErrBindingMismatch
							}
							if e = confirmCAS(ctx, record, st); e != nil {
								return zero, e
							}
							previousCAS := sourceCASPin
							if e = confirmCAS(ctx, record, st); e != nil || sourceCASPin != previousCAS {
								return zero, ErrFloorInvalid
							}
							confirmedRetirementProofs[retireConfirmed] = record.Body.Proof
							retireConfirmed++
							compactHead, compactRev, compactState = record.Body.Candidate, st.Revision, st
							pendingRecordPin, pendingOwner = zero, zero
							lostRecovered = true
							t.Log("actual lost confirmation: prior pin denied; independently pinned source-signed pending record reopened, fresh public process and exact repeated recovery verified")
							return compactHead, nil
						}
					}
					hooks.VerifyCompactPromotionV3 = func(ctx context.Context, r wirepeer.RoadmapCompactV3RecoveryContext, st wirepeer.RoadmapCompactV3Reservations) error {
						mu.Lock()
						matches := r.Expected == compactHead && st.Profile == compactProfile && st.Revision == compactRev && (!compactPromotionFaultV3 || compactFaultRejected)
						if compactReadbackConfirmV3 {
							public := normalCAS
							public.signer = nil
							record, e := public.read(normalCASPin)
							wantNormal := 5
							if compactUnifiedV3 {
								wantNormal = int(st.Revision) - retireConfirmed
								if !normalLost || !normalRecovered || !normalStorageRefused {
									matches = false
								}
							}
							if e != nil || normalConfirmed != wantNormal || record.Body.Sequence != 2*st.Revision || record.Body.PendingSlot != 0 || record.Body.Accepted != normalV3Head(r.Expected, st) {
								matches = false
							}
						}
						if compactReadbackConfirmV3 && matches {
							if e := exerciseCompactV3NormalPublic(ctx, compactNormalPublicInput{Dir: normalDir, Pin: normalCASPin, Gateway: r, State: st}); e != nil {
								matches = false
							}
							t.Logf("%d signed source normal confirmations follow exact durable gateway readback; two slots, public-only child", normalConfirmed)
						}
						finalFourth := compactFourthV3 && st.Revision == 19
						if finalFourth && (retireConfirmed != 2 || st.Replay != afterRetirement.Replay || st.RetirementSourceFloor != afterRetirement.RetirementSourceFloor || st.RetirementClockFloor != afterRetirement.RetirementClockFloor || st.SourceFloor <= st.RetirementSourceFloor || st.ClockFloor.Sequence <= st.RetirementClockFloor.Sequence) {
							matches = false
						}

						for i := 0; i < int(r.Profile.OwnerCount); i++ {
							row := st.Owners[i]
							at := ownerIndex(row.Owner)
							if compactPromotionFaultV3 && row.Owner == ids[target] {
								if row.Pending.Reference == ([32]byte{}) || row.Lineage.Current != ([32]byte{}) || row.Latest.Reference != ([32]byte{}) {
									matches = false
								}
								continue
							}
							if at < 0 || row.Lineage.Current != issued[row.Owner] || row.Lineage.Prior != [32]byte(lastRenew[at].PreviousGrant) || row.Lineage.Generation != func() uint64 {
								if finalFourth {
									return 5
								}
								if compactThreeV3 {
									return 4
								}
								return 2
							}() {
								matches = false
							}
						}
						mu.Unlock()
						if !matches {
							return ErrBindingMismatch
						}
						if compactThreeV3 {
							want := uint64(2)
							if finalFourth {
								want = 3
							}
							for i := 0; i < int(r.Profile.OwnerCount); i++ {
								row := st.Owners[i]
								if row.HistoryMeta[0].Generation != want || row.HistoryMeta[1].Generation != want+1 || row.LatestMeta.Generation != want+2 || row.HistoryMeta[0].Successor != row.HistoryMeta[1].Prior || row.HistoryMeta[1].Successor != row.LatestMeta.Prior || row.HistoryMeta[0].Deadline > clock() {
									return ErrBindingMismatch
								}
								if finalFourth && (row.History[0] != afterRetirement.Owners[i].History[0] || row.HistoryMeta[0] != afterRetirement.Owners[i].HistoryMeta[0] || row.History[1] != afterRetirement.Owners[i].Latest || row.HistoryMeta[1] != afterRetirement.Owners[i].LatestMeta || row.Lineage.Session != afterRetirement.Owners[i].Lineage.Session || row.Lineage.Channel != afterRetirement.Owners[i].Lineage.Channel || row.LatestMeta.SourceRevision <= st.RetirementSourceFloor || row.LatestMeta.Clock.Sequence <= st.RetirementClockFloor.Sequence) {
									return ErrBindingMismatch
								}
							}
						}
						if e := exerciseCompactV3PromotionPublic(ctx, r, st); e != nil {
							return e
						}
						if finalFourth {
							fourthVerified = true
							t.Log("fourth actual ACP promotion for both original streams after two signed retirements; revision19, exact replay commitment and retained proof lineage")
							return nil
						}
						if compactThreeV3 {
							if e := exerciseCompactV3ActualRetirement(ctx, store, r, st, compactHead, retention, retained, retentionClock, retentionClockKey, &retentionSequence); e != nil {
								return e
							}
							t.Log("three actual ACP promotions per owner; oldest disposition verified after both expiries, independently signed current source, public-only child; no pruning")
						}
						return nil
					}
				}
				if gatewayAnchorV2 {
					gc := wirepeer.RoadmapACPRetentionConfigV2{Scope: retentionConfig.Scope, SourceOperator: retentionConfig.SourceOperator, Profile: retentionConfig.Profile, SourcePin: retentionConfig.SourcePin, AnchorPin: retentionConfig.AnchorPin, ClockPin: retentionConfig.ClockPin}
					hooks.RetentionV2 = &wirepeer.RoadmapACPRetentionHooksV2{Config: gc,
						ExpectedHead: func(ctx context.Context, rev uint64) (wirepeer.RoadmapACPRetentionHeadV2, error) {
							mu.Lock()
							defer mu.Unlock()
							f, e := store.floor.Load(ctx, store.floor.sourceOperator, store.floor.profile)
							if e != nil || uint64(f.Generation) != rev || retained.Body.SourceRevision != f.Generation || retained.Body.SourceCheckpoint != f.Checkpoint {
								return wirepeer.RoadmapACPRetentionHeadV2{}, ErrFloorInvalid
							}
							head := wirepeer.RoadmapACPRetentionHeadV2{Floor: wirepeer.RoadmapACPRetentionFloorV2{SourceOperator: f.SourceOperator, Profile: f.Profile, Generation: uint64(f.Generation), Checkpoint: [32]byte(f.Checkpoint), SignedEvidence: f.SignedEvidence}, Pin: retained.Pin}
							retainedHeads[rev] = head
							return head, nil
						},
						Readback: func(ctx context.Context, ch wirepeer.RoadmapACPRetentionChallengeV2) ([]byte, error) {
							mu.Lock()
							defer mu.Unlock()
							req := retentionClockChallenge{Scope: ch.Scope, PriorPin: ch.PriorPin, Nonce: ch.Nonce, SourceRevision: AuthorityGeneration(ch.SourceRevision), SourceCheckpoint: CheckpointDigest(ch.SourceCheckpoint)}
							proof, e := retention.freshReadback(ctx, req, retentionClock)
							if e != nil {
								return nil, e
							}
							if gatewayAnchorFault && !gatewayAnchorStoreFault && !gatewayAnchorTimeout && !compactPromotionFaultV3 && !compactAdmissionFaultV3 && ch.SourceRevision == gatewayTargetRevision {
								proof.Signature[0] ^= 1
							}
							wire, e := json.Marshal(proof)
							if e == nil && compactReadbackConfirmV3 {
								normalIntent = wirepeer.RoadmapCompactV3NormalIntent{ACK: retainedACK[ch.SourceRevision], Head: retainedHeads[ch.SourceRevision], Challenge: ch, Readback: bytes.Clone(wire), PriorDeadline: normalPriorDeadline}
							}
							if (gatewayAnchorStoreFault || gatewayAnchorTimeout || compactPromotionFaultV3 || compactAdmissionFaultV3) && ch.SourceRevision == gatewayTargetRevision && e == nil {
								ack := retainedACK[ch.SourceRevision]
								if ack.SourceRevision != ch.SourceRevision {
									return nil, ErrBindingMismatch
								}
								if _, ee := wirepeer.VerifyRoadmapACPRetentionV2(gc, retainedHeads[ch.SourceRevision], ack.SourceRevision, ch, wire, wirepeer.RoadmapACPRetentionClockFloorV2{}); ee != nil {
									return nil, ee
								}
								validStoreFaultProof = true
							}
							if e == nil && !(gatewayAnchorFault && ch.SourceRevision == gatewayTargetRevision) {
								expectation, ee := wirepeer.NewRoadmapACPRetentionExpectationV2(retainedACK[ch.SourceRevision], retainedHeads[ch.SourceRevision], ch, wire)
								if ee != nil {
									return nil, ee
								}
								retainedExpected = append(retainedExpected, expectation)
							}
							return wire, e
						},
					}
					if !gatewayAnchorFault {
						hooks.VerifyRetentionRecoveryV2 = func(ctx context.Context, r wirepeer.RoadmapACPCommitRecoveryContext, dir string) error {
							return exerciseRetentionRecoveryV2Process(ctx, r, dir, gc, retainedExpected)
						}
					}
				}

				if lateV2 {
					hooks.ExpectFailedTarget = true
					hooks.RevokeDuringConfirmationV2 = !gatewayAnchorFault
					hooks.AnchorFailureV2 = gatewayAnchorFault
					hooks.AnchorStoreFailureV2 = gatewayAnchorStoreFault
					hooks.AnchorTimeoutV2 = gatewayAnchorTimeout
					hooks.PreparedWithdrawalV2 = preparedV2
					hooks.ExpiryWithdrawalV2 = expiryV2 && !gatewayAnchorFault
					hooks.ConfirmWithdrawalV2 = func(ctx context.Context, r wirepeer.RoadmapACPWithdrawalV2RecoveryContext) error {
						mu.Lock()
						defer mu.Unlock()
						record, e := readSourceV2Expectation(lateDir, lateConfig, ids[target], latePin)
						if e != nil {
							return e
						}
						lateProof := record.Body.Applied
						if e = exerciseSourceV2RecoveryProcess(ctx, lateDir, lateConfig, ids[target], latePin, r); e != nil {
							return e
						}
						if r.Anchor.ReceiptPin != gatewayPin || r.Anchor.Issuer != [32]byte(issuerPub) || r.Anchor.Policy != [32]byte(route.Key.PolicyHash) ||
							lateProof.Body.ACP == nil || lateProof.Body.ACP.Owner != ids[target] || lateProof.Body.Request.Previous != [32]byte(lastRenew[target].PreviousGrant) ||
							lateProof.Body.Successor != func() [32]byte {
								if preparedV2 {
									return prepared[ids[target]]
								}
								return issued[ids[target]]
							}() || sha256.Sum256(lateProof.Body.Request.Proof[:]) != [32]byte(requests[target].Key.ProofThumbprint) {
							return ErrBindingMismatch
						}
						bad := r
						bad.Anchor.Checkpoint[0] ^= 1
						if _, e := wirepeer.ReadRoadmapACPWithdrawalV2(bad, lateProof, gatewayPin); e == nil {
							return ErrInvalidAuthority
						}
						wrong := lateProof
						wrong.ReceiptDigest[0] ^= 1
						if _, e := wirepeer.ReadRoadmapACPWithdrawalV2(r, wrong, gatewayPin); e == nil {
							return ErrInvalidAuthority
						}
						receipt, e := wirepeer.ReadRoadmapACPWithdrawalV2(r, lateProof, gatewayPin)
						if e != nil {
							return e
						}
						if target == 0 && receipt.Body.Terminal.Revision >= r.Anchor.Revision {
							return ErrBindingMismatch
						}
						at := clock()
						// Reopen after actual original streams have been checked
						// but BEFORE terminal source CAS. Issued sibling is
						// intentionally quarantined on ordinary source reopen.
						var reopened *desktopMultiPolicyStore
						reopened, state, e = openDesktopMultiPolicyStore(ctx, filepath.Join(root, "state"), filepath.Join(root, "anchor"), route, [32]byte(pin), anchor, at)
						if e != nil {
							return e
						}
						for _, row := range state.Rows {
							if row.Phase != desktopPolicyRevoking {
								return ErrBindingMismatch
							}
							if ok, e := reopened.authorizeIntent(ctx, at, row.Device); e != nil || ok {
								return ErrBindingMismatch
							}
						}
						store = reopened
						priorRevision := state.Revision
						if _, e = store.confirmWithdrawalV2(ctx, priorRevision, at, r, filepath.Join(lateDir, "absent"), lateConfig, ids[target], latePin); e == nil {
							return ErrInvalidAuthority
						}
						if _, e = store.confirmWithdrawalV2(ctx, priorRevision, at, bad, lateDir, lateConfig, ids[target], latePin); e == nil {
							return ErrInvalidAuthority
						}
						if preparedV2 != (record.Body.Lineage == "prepared") {
							return ErrBindingMismatch
						}
						if expiryV2 {
							deadline := uint64(lateProof.Body.Deadline)
							if deadline <= at {
								return ErrBindingMismatch
							}
							state, e = store.observe(ctx, deadline-1)
							if e != nil {
								return e
							}
							priorRevision = state.Revision
							if _, e = store.confirmWithdrawalV2(ctx, priorRevision, deadline-1, r, lateDir, lateConfig, ids[target], latePin); !errors.Is(e, ErrPolicyDenied) {
								return ErrInvalidAuthority
							}
							state, e = store.observe(ctx, deadline-1)
							if e != nil || state.Revision != priorRevision {
								return ErrBindingMismatch
							}
							at = deadline
							expiryV2At = deadline
						}
						state, e = store.confirmWithdrawalV2(ctx, priorRevision, at, r, lateDir, lateConfig, ids[target], latePin)
						if e != nil {
							return e
						}
						if state.Revision != priorRevision+1 {
							return ErrBindingMismatch
						}
						if _, e = store.confirmWithdrawalV2(ctx, state.Revision, at, r, lateDir, lateConfig, ids[target], latePin); e == nil {
							return ErrInvalidAuthority
						}
						return nil
					}
				}
				err = wirepeer.RoadmapSharedACPRenewal(ctx, idempotencyTestRoot(t), [32]byte(issuerPub), ids, target, issue, before, confirmed, hooks)
			} else if coldMode {
				var boot wirepeer.RoadmapACPColdWithdrawalContext
				var original [32]byte
				recover := func(ctx context.Context, r wirepeer.RoadmapACPColdWithdrawalContext) ([]byte, error) {
					if wirepeer.VerifyRoadmapACPColdWithdrawal(r) != nil || r.Expected.Owner != ids[1-target] || r.Expected.Digest != issued[ids[1-target]] || sha256.Sum256(r.Expected.Proof[:]) != [32]byte(requests[1-target].Key.ProofThumbprint) || r.Expected.Generation != 1 || r.Expected.Anchor.Issuer != [32]byte(issuerPub) || r.Expected.Anchor.Policy != [32]byte(route.Key.PolicyHash) {
						return nil, ErrBindingMismatch
					}
					boot = r
					original = r.Expected.Digest
					at := clock()
					reopened, restored, e := openDesktopMultiPolicyStore(ctx, filepath.Join(root, "state"), filepath.Join(root, "anchor"), route, [32]byte(pin), anchor, at)
					if e != nil {
						return nil, e
					}
					mu.Lock()
					store, state = reopened, restored
					mu.Unlock()
					var until uint64
					for _, row := range restored.Rows {
						if row.Device.ID == ids[target] && (row.Phase != desktopPolicyRevoked || !row.RevokeIntent) {
							return nil, ErrBindingMismatch
						}
						if row.Device.ID == ids[1-target] {
							if row.Phase != desktopPolicyRevoking || row.Prepared != nil || row.RevokeIntent || row.GrantDigest != original || row.IssuedUntil != uint64(r.Expected.Expires) {
								return nil, ErrBindingMismatch
							}
							until = row.IssuedUntil
						}
					}
					if until <= at {
						return nil, ErrExpired
					}
					i := 1 - target
					oldRequest := cloneACPRequest(requests[i])
					// ACP idempotency may return the exact old signed grant, but
					// the restored gateway rejects that grant.
					cached, e := providers[i].Acquire(ctx, oldRequest)
					if e != nil || sha256.Sum256(cached.ExactRouteGrant) != original {
						return nil, ErrBindingMismatch
					}
					pending := cloneACPRequest(oldRequest)
					pending.RequestID[3] ^= 0x41
					pending.Intent.ExpiresAt = at + 15
					pending.DeadlineUnix = at + 20
					mu.Lock()
					requests[i] = pending
					mu.Unlock()
					if _, e = providers[i].Acquire(ctx, pending); !errors.Is(e, ErrPolicyDenied) {
						return nil, ErrBindingMismatch
					}
					state, e = store.observe(ctx, clock())
					if e != nil {
						return nil, e
					}
					if _, e = store.confirmWithdrawal(ctx, state.Revision, clock(), ids[i], original); !errors.Is(e, ErrPolicyDenied) {
						return nil, ErrBindingMismatch
					}
					timer := time.NewTimer(max(time.Until(time.Unix(int64(until), 0).Add(100*time.Millisecond)), 0))
					defer timer.Stop()
					select {
					case <-timer.C:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					at = clock()
					state, e = store.observe(ctx, at)
					if e != nil {
						return nil, e
					}
					// Wrong owner/digest cannot resolve the pending ledger.
					wrong := original
					wrong[0] ^= 1
					if _, e = store.confirmWithdrawal(ctx, state.Revision, at, ids[i], wrong); !errors.Is(e, ErrBindingMismatch) {
						return nil, ErrBindingMismatch
					}
					state, e = store.confirmWithdrawal(ctx, state.Revision, at, ids[i], original)
					if e != nil {
						return nil, e
					}
					fresh := cloneACPRequest(pending)
					fresh.RequestID[3] ^= 0x42
					fresh.Intent.ExpiresAt = at + 15
					fresh.DeadlineUnix = at + 20
					mu.Lock()
					requests[i] = fresh
					mu.Unlock()
					result, e := providers[i].Acquire(ctx, fresh)
					if e != nil || sha256.Sum256(result.ExactRouteGrant) == original || sha256.Sum256(result.ExactRouteGrant) != issued[ids[i]] {
						return nil, ErrBindingMismatch
					}
					denied := cloneACPRequest(requests[target])
					denied.RequestID[3] ^= 0x55
					denied.Intent.ExpiresAt = at + 15
					denied.DeadlineUnix = at + 20
					mu.Lock()
					requests[target] = denied
					mu.Unlock()
					if _, e = providers[target].Acquire(ctx, denied); !errors.Is(e, ErrPolicyDenied) {
						return nil, ErrBindingMismatch
					}
					return result.ExactRouteGrant, nil
				}
				signFresh := func(ctx context.Context, p wirepeer.RoadmapACPColdFreshDecision) ([]byte, error) {
					if ctx.Err() != nil || p.Installation != boot.Expected.Anchor.Installation || p.Challenge != boot.Expected.BootChallenge || p.Revision != boot.Expected.Anchor.Revision+1 ||
						p.Candidate.Owner != ids[1-target] || p.Candidate.Leaf != boot.Expected.Leaf || p.Candidate.Proof != boot.Expected.Proof ||
						p.Candidate.Digest != issued[ids[1-target]] || p.Candidate.Digest == original || p.Candidate.Expires != int64(requests[1-target].Intent.ExpiresAt) {
						return nil, ErrBindingMismatch
					}
					msg, e := wirepeer.RoadmapACPColdFreshSigningBytes(p)
					if e != nil {
						return nil, e
					}
					return ed25519.Sign(issuer, msg), nil
				}
				err = wirepeer.RoadmapSharedACPColdRestart(ctx, idempotencyTestRoot(t), [32]byte(issuerPub), ids, target, issue, before, confirmed, wirepeer.RoadmapACPColdHooks{Policy: [32]byte(route.Key.PolicyHash), Recover: recover, SignFresh: signFresh})
				if err != nil {
					t.Fatal(err)
				}
				state, err = store.observe(ctx, clock())
				if err != nil {
					t.Fatal(err)
				}
				for _, row := range state.Rows {
					if row.Device.ID == ids[target] && (row.Phase != desktopPolicyRevoked || !row.RevokeIntent) {
						t.Fatal("revoked identity revived")
					}
					if row.Device.ID == ids[1-target] && (row.Phase != desktopPolicyIssued || row.GrantDigest == original || row.GrantDigest != issued[row.Device.ID]) {
						t.Fatal("fresh grant not durably issued")
					}
				}
				t.Log("actual ACP fresh Acquire after signed cold withdrawal and real predecessor expiry, revoked target denied")
				return
			} else {
				err = wirepeer.RoadmapSharedACPAdmission(ctx, idempotencyTestRoot(t), [32]byte(issuerPub), ids, target, issue, before, confirmed)
			}
			if err != nil {
				t.Fatal(err)
			}
			if compactLostConfirmV3 && !lostRecovered {
				t.Fatal("lost durable retirement confirmation was not recovered")
			}
			if compactFourthV3 && !fourthVerified {
				t.Fatal("fourth actual post-retirement generation not verified")
			}
			if compactRetireV3 && retireConfirmed != 2 {
				t.Fatalf("two actual durable retirements not confirmed: %d", retireConfirmed)
			}
			if (gatewayAnchorStoreFault || gatewayAnchorTimeout || compactPromotionFaultV3 || compactAdmissionFaultV3) && !validStoreFaultProof {
				t.Fatal("missing verified source ACK and anchor proof before selected provider/storage fault")
			}
			if expiryV2 {
				if expiryV2At == 0 {
					t.Fatal("expiry disposition not reached")
				}
				reopened, restored, e := openDesktopMultiPolicyStore(ctx, filepath.Join(root, "state"), filepath.Join(root, "anchor"), route, [32]byte(pin), anchor, expiryV2At)
				if e != nil {
					t.Fatal(e)
				}
				for _, row := range restored.Rows {
					if row.Device.ID == ids[target] {
						if row.Phase != desktopPolicyAllowed || row.GrantDigest != ([32]byte{}) || row.Prepared != nil || row.PreviousDigest != nil || row.RevokeIntent {
							t.Fatal("expiry restored artifact or lost administrative intent")
						}
					} else if row.Phase != desktopPolicyRevoking || row.GrantDigest != issued[row.Device.ID] {
						t.Fatal("sibling source lineage changed")
					}
				}
				_ = reopened
				t.Log("actual gateway target withdrawal; exact synthetic source expiry boundary recovered only administrative intent; no grant restored")
				return
			}
			if committedFault {
				if retentionGate && (retentionVerified != 1 || retentionRejected != 1) {
					t.Fatalf("anchor control not exercised: verified=%d rejected=%d", retentionVerified, retentionRejected)
				}
				// Source committed the exact successor before ack storage failed.
				// The gate denies both old/new use; reopen must retain both digests
				// and quarantine the committed source issuance, not fabricate an
				// uncommitted prepared candidate or restore permission.
				reopened, restored, e := openDesktopMultiPolicyStore(ctx, filepath.Join(root, "state"), filepath.Join(root, "anchor"), route, [32]byte(pin), anchor, clock())
				if e != nil {
					t.Fatal(e)
				}
				for _, row := range restored.Rows {
					if row.Phase != desktopPolicyRevoking || row.RevokeIntent || row.GrantDigest != issued[row.Device.ID] || row.Prepared != nil || row.PreviousDigest == nil || *row.PreviousDigest == row.GrantDigest || row.effectiveLeaseGeneration() != 2 {
						t.Fatal("committed lineage lost after acknowledgement storage failure")
					}
					if ok, e := reopened.authorizeIntent(ctx, clock(), row.Device); e != nil || ok {
						t.Fatal("source reopened authority", e)
					}
				}
				if recoveredOwner != ids[target] || recoveredPrior != [32]byte(lastRenew[target].PreviousGrant) || recoveredSuccessor != issued[ids[target]] || recoveredGeneration != 1 || recoveredDeadline == 0 {
					t.Fatal("committed pair proof not recovered")
				}
				at := clock()
				restored, e = reopened.observe(ctx, at)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = reopened.confirmCommittedRenewalWithdrawal(ctx, restored.Revision, at, recoveredOwner, recoveredPrior, recoveredSuccessor, recoveredGeneration, recoveredIssuedAt, recoveredDeadline); !errors.Is(e, ErrPolicyDenied) {
					t.Fatal("unexpired committed pair resolved", e)
				}
				// Source clock advances only in the synthetic ledger; live gate
				// already proved both target digests retired. The verified pair
				// and exact committed expiry are required, not mere elapsed time.
				restored, e = reopened.observe(ctx, recoveredDeadline-1)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = reopened.confirmCommittedRenewalWithdrawal(ctx, restored.Revision, recoveredDeadline-1, recoveredOwner, recoveredPrior, recoveredSuccessor, recoveredGeneration, recoveredIssuedAt, recoveredDeadline); !errors.Is(e, ErrPolicyDenied) {
					t.Fatal("early committed pair resolved", e)
				}
				restored, e = reopened.confirmCommittedRenewalWithdrawal(ctx, restored.Revision, recoveredDeadline, recoveredOwner, recoveredPrior, recoveredSuccessor, recoveredGeneration, recoveredIssuedAt, recoveredDeadline)
				if e != nil {
					t.Fatal(e)
				}
				for _, row := range restored.Rows {
					if row.Device.ID == recoveredOwner {
						if row.Phase != desktopPolicyAllowed || row.GrantDigest != ([32]byte{}) || row.PreviousDigest != nil || row.Prepared != nil {
							t.Fatal("old committed authority restored")
						}
					} else if row.Phase != desktopPolicyRevoking || row.GrantDigest != issued[row.Device.ID] {
						t.Fatal("unaffected source lineage changed")
					}
				}
				if e = persistRoadmapSourceWithdrawal(ctx, reopened, restored, recoveredDeadline, withdrawalOutcomeDir, recoveredReceipt, "committed", recoveredGatewayPin, [32]byte(pin), anchor, &sourceWithdrawalExpected); e != nil {
					t.Fatal(e)
				}
				if _, e = reopened.confirmCommittedRenewalWithdrawal(ctx, restored.Revision, recoveredDeadline, recoveredOwner, recoveredPrior, recoveredSuccessor, recoveredGeneration, recoveredIssuedAt, recoveredDeadline); e == nil {
					t.Fatal("duplicate committed pair accepted")
				}
				if e = verifyCurrentWithdrawal(ctx, restored.Revision); e != nil {
					t.Fatal(e)
				}
				if retentionGate {
					t.Log("source CAS committed; tampered fresh anchor readback denied successor and remotely reset target; original sibling stream continued with independently verified head; fresh verified pair and exact successor expiry restored only unspent administrative intent")
				} else {
					t.Log("source CAS committed; unavailable ACK storage denied target, original sibling continued; fresh verified pair and exact successor expiry restored only unspent administrative intent")
				}
				return
			}

			if journalFault {
				// Actual signed source Renew prepared the candidate before the
				// failing gateway checkpoint write. No usable successor/receipt
				// leaves the poisoned gateway. The source must stay pending.
				reopened, restored, e := openDesktopMultiPolicyStore(ctx, filepath.Join(root, "state"), filepath.Join(root, "anchor"), route, [32]byte(pin), anchor, clock())
				if e != nil {
					t.Fatal(e)
				}
				for _, row := range restored.Rows {
					if row.Phase != desktopPolicyRevoking || row.RevokeIntent || row.GrantDigest != issued[row.Device.ID] {
						t.Fatal("durability failure reopened authority")
					}
					if row.Device.ID == ids[target] && (row.Prepared == nil || row.Prepared.Digest != prepared[row.Device.ID] || row.Prepared.Digest == row.GrantDigest) {
						t.Fatal("source candidate not retained as uncertain")
					}
					if ok, e := reopened.authorizeIntent(ctx, clock(), row.Device); e != nil || ok {
						t.Fatal("source admission after failed gateway write", e)
					}
				}
				t.Log("actual ACP prepared successor remains uncertain after failed gateway checkpoint; both streams cancelled and fresh admission denied")
				return
			}
			state, err = store.observe(ctx, clock())
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range state.Rows {
				if row.Device.ID == ids[target] {
					if failConfirmation {
						if ((revokeDuring && row.Phase != desktopPolicyRevoked) || (!revokeDuring && row.Phase != desktopPolicyRevoking)) || row.RevokeIntent != revokeDuring || row.GrantDigest != issued[row.Device.ID] || row.Prepared == nil || row.Prepared.Digest != prepared[row.Device.ID] {
							t.Fatal("ambiguous target not pending")
						}
					} else if row.Phase != desktopPolicyRevoked || row.GrantDigest != issued[row.Device.ID] {
						t.Fatal("target not confirmed")
					}
				}
				if row.Device.ID == ids[1-target] && (((!lateV2 && row.Phase != desktopPolicyIssued) || (lateV2 && row.Phase != desktopPolicyRevoking)) || row.GrantDigest != issued[row.Device.ID]) {
					t.Fatal("sibling policy changed")
				}
			}
			// This is a real reopen of the independently anchored policy
			// files after the gateway rehearsal, not a gateway/process restart.
			reopened, restored, e := openDesktopMultiPolicyStore(ctx, filepath.Join(root, "state"), filepath.Join(root, "anchor"), route, [32]byte(pin), anchor, clock())
			if e != nil {
				t.Fatal(e)
			}
			for _, row := range restored.Rows {
				if row.GrantDigest != issued[row.Device.ID] {
					t.Fatal("exact digest lost on reopen")
				}
				if row.Device.ID == ids[target] {
					if failConfirmation {
						if ((revokeDuring && row.Phase != desktopPolicyRevoked) || (!revokeDuring && row.Phase != desktopPolicyRevoking)) || row.RevokeIntent != revokeDuring || row.Prepared == nil || row.Prepared.Digest != prepared[row.Device.ID] {
							t.Fatal("ambiguous target lost on reopen")
						}
					} else if row.Phase != desktopPolicyRevoked || !row.RevokeIntent {
						t.Fatal("confirmed revoke resurrected")
					}
				}
				if row.Device.ID == ids[1-target] && (row.Phase != desktopPolicyRevoking || row.RevokeIntent) {
					t.Fatal("unconfirmed sibling not withdrawal-pending")
				}
				if allowed, e := reopened.authorizeIntent(ctx, clock(), row.Device); e != nil || allowed {
					t.Fatal("reopen restored old authority", e)
				}
			}
			if failConfirmation && revokeDuring {
				current, e := reopened.observe(ctx, clock())
				if e != nil {
					t.Fatal(e)
				}
				if e = verifyCurrentWithdrawal(ctx, current.Revision); e != nil {
					t.Fatal(e)
				}
			}
			if failConfirmation && !revokeDuring {
				if recoveredOwner != ids[target] || recoveredPrior != issued[ids[target]] || recoveredSuccessor != prepared[ids[target]] || recoveredGeneration != 1 {
					t.Fatal("verified receipt did not survive source handoff")
				}
				if _, e = reopened.confirmRenewalWithdrawal(ctx, restored.Revision, clock(), recoveredOwner, recoveredPrior, recoveredSuccessor, recoveredGeneration); !errors.Is(e, ErrPolicyDenied) {
					t.Fatal("unexpired candidate accepted", e)
				}
				// Deterministic source clock boundary only; the real loopback
				// application stream was already independently reset.
				var expiry uint64
				for _, row := range restored.Rows {
					if row.Device.ID == recoveredOwner {
						if row.Prepared == nil || row.Prepared.IssuedAt != recoveredIssuedAt {
							t.Fatal("prepared issuance mismatch")
						}
						expiry = row.Prepared.ExpiresAt
					}
				}
				if expiry == 0 || expiry != recoveredDeadline {
					t.Fatal("missing or mismatched expiry")
				}
				if _, e = reopened.confirmRenewalWithdrawal(ctx, restored.Revision, expiry, recoveredOwner, recoveredPrior, recoveredSuccessor, recoveredGeneration); e != nil {
					t.Fatal("exact receipt did not restore unspent intent", e)
				}
				terminal, e := reopened.observe(ctx, expiry)
				if e != nil {
					t.Fatal(e)
				}
				if e = persistRoadmapSourceWithdrawal(ctx, reopened, terminal, expiry, withdrawalOutcomeDir, recoveredReceipt, "prepared", recoveredGatewayPin, [32]byte(pin), anchor, &sourceWithdrawalExpected); e != nil {
					t.Fatal(e)
				}
				if e = verifyCurrentWithdrawal(ctx, terminal.Revision); e != nil {
					t.Fatal(e)
				}
				for _, row := range terminal.Rows {
					if row.Device.ID == recoveredOwner && (row.Phase != desktopPolicyAllowed || row.Prepared != nil || row.GrantDigest != ([32]byte{})) {
						t.Fatal("recovery restored old grant or lost entitlement")
					}
				}
			}
			if revokeDuring {
				t.Log("explicit admin revoke interleaved between gateway apply and source confirmation; target reset/fresh denial, sibling same stream, complete independently signed pair confirmed and terminal evidence preserved")
			} else if failConfirmation {
				t.Log("applied successor not delivered on failed source confirmation; target stream reset and fresh access denied, sibling same stream; exact uncertain lineage persisted, only verified pair after source reopen and deterministic successor expiry restores unspent intent")
			} else if preparedV2 {
				t.Log("prepared source never committed or ACKed; v2 terminal proof revoked exact uncertain pair, sibling original survived")
			} else if lateV2 {
				t.Log("late signed source ACK denied after explicit source+gateway revocation; exact v2 terminal proof verified; source terminal CAS reopened; original sibling stream survived")
			} else if renewable {
				t.Log("actual ACP renewals applied with signed receipts across original deadlines; selective reset and sibling same original stream; exact withdrawal persisted")
			} else {
				t.Log("both signed ACP default-deny/grant/revoke, exact replay denied at gateway, original sibling continued, signed withdrawal persisted, old unconfirmed issuance pending on reopen")
			}

		})
	}
}

var configureRoadmapProtectedReceipt func(*testing.T, context.Context, string, *wirepeer.RoadmapACPRenewalHooks) error

const roadmapReceiptChild = "NBSR_SYNTHETIC_RECEIPT_VERIFY_CHILD"

func TestACPReceiptRecoverySubprocessWorker(t *testing.T) {
	if os.Getenv(roadmapReceiptChild) != "1" {
		t.Skip("worker only")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 8193))
	var r wirepeer.RoadmapACPRecoveryContext
	if e != nil || len(raw) > 8192 || json.Unmarshal(raw, &r) != nil {
		t.Fatal("bad synthetic recovery input")
	}
	if wirepeer.VerifyRoadmapACPRecovery(r) != nil {
		fmt.Println("NBSR_RECEIPT_DENIED")
		return
	}
	fmt.Println("NBSR_RECEIPT_VERIFIED")
}
func exerciseRoadmapReceiptRecoveryProcess(ctx context.Context, recovery wirepeer.RoadmapACPRecoveryContext) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	try := func(r wirepeer.RoadmapACPRecoveryContext, expected string) error {
		input, e := json.Marshal(r)
		if e != nil {
			return e
		}
		cmd := exec.CommandContext(ctx, executable, "-test.run=^TestACPReceiptRecoverySubprocessWorker$", "-test.count=1")
		cmd.Env = append(os.Environ(), roadmapReceiptChild+"=1", "GORACE=atexit_sleep_ms=0")
		cmd.Stdin = bytes.NewReader(input)
		out, e := cmd.CombinedOutput()
		if e != nil || !bytes.Contains(out, []byte(expected+"\n")) {
			return ErrBindingMismatch
		}
		return nil
	}
	if err = try(recovery, "NBSR_RECEIPT_VERIFIED"); err != nil {
		return err
	}
	for _, wrong := range []wirepeer.RoadmapACPRecoveryContext{
		func() wirepeer.RoadmapACPRecoveryContext { r := recovery; r.Pin[0] ^= 1; return r }(),
		func() wirepeer.RoadmapACPRecoveryContext {
			r := recovery
			r.Decision.Request.Installation[0] ^= 1
			return r
		}(),
		func() wirepeer.RoadmapACPRecoveryContext { r := recovery; r.Decision.Successor[0] ^= 1; return r }(),
		func() wirepeer.RoadmapACPRecoveryContext { r := recovery; r.FloorRevision++; return r }(),
		func() wirepeer.RoadmapACPRecoveryContext { r := recovery; r.FloorChecksum[0] ^= 1; return r }(),
		func() wirepeer.RoadmapACPRecoveryContext {
			r := recovery
			r.ReceiptDir = filepath.Join(r.ReceiptDir, "absent")
			return r
		}(),
	} {
		if err = try(wrong, "NBSR_RECEIPT_DENIED"); err != nil {
			return err
		}
	}
	return nil
}

const roadmapCommitRecoveryChild = "NBSR_SYNTHETIC_COMMIT_RECOVERY_CHILD"

type roadmapCommitRecoveryInput struct {
	Context  wirepeer.RoadmapACPCommitRecoveryContext
	Expected []wirepeer.RoadmapACPCommitRecovered
}

func TestACPCommitRecoverySubprocessWorker(t *testing.T) {
	if os.Getenv(roadmapCommitRecoveryChild) != "1" {
		t.Skip("worker only")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 32769))
	var input roadmapCommitRecoveryInput
	if e != nil || len(raw) > 32768 || json.Unmarshal(raw, &input) != nil || (len(input.Expected) != 2 && len(input.Expected) != 6 && len(input.Expected) != 8) {
		t.Fatal("invalid recovery input")
	}
	ctx := input.Context
	rows, e := wirepeer.VerifyRoadmapACPCommitRecovery(ctx)
	if e != nil || !reflect.DeepEqual(rows, input.Expected) {
		t.Fatal("unexpected cold public-only outcome classification", e)
	}
	for _, expected := range input.Expected {
		have, err := wirepeer.VerifyRoadmapACPCommittedDecision(ctx, expected.Decision)
		if expected.SourceRevision == 0 {
			if err == nil {
				t.Fatal("missing signed source outcome accepted")
			}
		} else if err != nil || have != expected {
			t.Fatal("historical committed proof rejected", err)
		}
	}
	wrong := ctx
	wrong.SourcePin[0] ^= 1
	if _, e = wirepeer.VerifyRoadmapACPCommitRecovery(wrong); e == nil {
		t.Fatal("wrong source pin accepted")
	}
	wrong = ctx
	wrong.Anchor.ReceiptPin[0] ^= 1
	if _, e = wirepeer.VerifyRoadmapACPCommitRecovery(wrong); e == nil {
		t.Fatal("wrong gateway pin accepted")
	}
	wrong = ctx
	wrong.Anchor.Checkpoint[0] ^= 1
	if _, e = wirepeer.VerifyRoadmapACPCommitRecovery(wrong); e == nil {
		t.Fatal("wrong checkpoint accepted")
	}
	wrong = ctx
	wrong.Anchor.Revision--
	if _, e = wirepeer.VerifyRoadmapACPCommitRecovery(wrong); e == nil {
		t.Fatal("stale checkpoint accepted")
	}
	wrong = ctx
	wrong.OutcomeDir = filepath.Join(ctx.OutcomeDir, "absent")
	if _, e = wirepeer.VerifyRoadmapACPCommitRecovery(wrong); e == nil {
		t.Fatal("absent journal accepted")
	}
	for _, expected := range input.Expected {
		d := expected.Decision
		d.Owner[0] ^= 1
		if _, e = wirepeer.VerifyRoadmapACPCommittedDecision(ctx, d); e == nil {
			t.Fatal("cross-owner proof accepted")
		}
	}
	fmt.Println("NBSR_COMMIT_RECOVERY_VERIFIED")
}
func exerciseRoadmapCommitRecoveryProcess(ctx context.Context, r wirepeer.RoadmapACPCommitRecoveryContext, expected []wirepeer.RoadmapACPCommitRecovered) error {
	executable, e := os.Executable()
	if e != nil {
		return e
	}
	raw, e := json.Marshal(roadmapCommitRecoveryInput{Context: r, Expected: expected})
	if e != nil {
		return e
	}
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestACPCommitRecoverySubprocessWorker$", "-test.count=1")
	cmd.Env = append(os.Environ(), roadmapCommitRecoveryChild+"=1", "GORACE=atexit_sleep_ms=0")
	cmd.Stdin = bytes.NewReader(raw)
	out, e := cmd.CombinedOutput()
	if e != nil || !bytes.Contains(out, []byte("NBSR_COMMIT_RECOVERY_VERIFIED\n")) {
		return fmt.Errorf("cold commit verifier failed: %w", ErrBindingMismatch)
	}
	return nil
}

// Source fixture signs a separate historical withdrawal outcome after exact
// durable CAS and independently anchored readback, never from a gateway ACK
// or local in-memory row alone. The verified pair came from pinned readback.
func persistRoadmapSourceWithdrawal(ctx context.Context, s *desktopMultiPolicyStore, committed desktopMultiPolicySnapshot, at uint64, dir string, receipt wirepeer.RoadmapACPLineageWithdrawalReceipt, lineage string, gateway, source [32]byte, key ed25519.PrivateKey, expected *wirepeer.RoadmapACPWithdrawalExpectation) error {
	state, e := s.observe(ctx, at)
	if e != nil || state.Revision != committed.Revision {
		return ErrBindingMismatch
	}
	d := receipt.Body.Decision
	for _, row := range state.Rows {
		if row.Device.ID != d.Owner || row.Revision != state.Revision {
			continue
		}
		disposition := ""
		if row.Phase == desktopPolicyRevoked && row.RevokeIntent {
			if lineage == "prepared" {
				if row.GrantDigest != d.Request.Previous || row.Prepared == nil || row.Prepared.Digest != d.Successor || row.Prepared.Generation != d.Generation || row.Prepared.IssuedAt != d.IssuedAt || row.Prepared.ExpiresAt != uint64(d.Deadline) {
					return ErrBindingMismatch
				}
			} else if lineage == "committed" {
				if row.GrantDigest != d.Successor || row.PreviousDigest == nil || *row.PreviousDigest != d.Request.Previous || row.Prepared != nil || row.effectiveLeaseGeneration() != d.Generation || row.IssuedAt != d.IssuedAt || row.IssuedUntil != uint64(d.Deadline) {
					return ErrBindingMismatch
				}
			} else {
				return ErrBindingMismatch
			}
			disposition = "terminal"
		} else if row.GrantDigest == ([32]byte{}) && row.Prepared == nil && row.PreviousDigest == nil && row.LeaseGeneration == 0 && !row.RevokeIntent && at >= uint64(d.Deadline) {
			if row.Phase == desktopPolicyAllowed {
				disposition = "expired_allowed"
			} else if row.Phase == desktopPolicyEnrolled {
				disposition = "expired_enrolled"
			}
		}
		if disposition == "" {
			return ErrBindingMismatch
		}
		ack, e := wirepeer.SignRoadmapACPSourceWithdrawalOutcome(receipt, uint64(state.Revision), at, lineage, disposition, key)
		if e != nil {
			return e
		}
		if e = wirepeer.PersistRoadmapACPSourceWithdrawalOutcome(dir, ack, receipt, gateway, source); e != nil {
			return e
		}
		got, e := wirepeer.ReadRoadmapACPSourceWithdrawalOutcome(dir, receipt, gateway, source)
		if e != nil || got != ack || expected == nil {
			return ErrBindingMismatch
		}
		*expected = wirepeer.RoadmapACPWithdrawalExpectation{SourceRevision: uint64(state.Revision), ResolvedAt: at, Lineage: lineage, Disposition: disposition}
		return nil
	}
	return ErrBindingMismatch
}

const roadmapWithdrawalRecoveryChild = "NBSR_SYNTHETIC_WITHDRAWAL_RECOVERY_CHILD"

func TestACPWithdrawalRecoverySubprocessWorker(t *testing.T) {
	if os.Getenv(roadmapWithdrawalRecoveryChild) != "1" {
		t.Skip("worker only")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 32769))
	var r wirepeer.RoadmapACPWithdrawalRecoveryContext
	if e != nil || len(raw) > 32768 || json.Unmarshal(raw, &r) != nil {
		t.Fatal("bad current withdrawal recovery context")
	}
	got, e := wirepeer.VerifyRoadmapACPWithdrawalRecovery(r)
	if e != nil || got.SourceRevision != r.Expected.SourceRevision || got.Disposition != r.Expected.Disposition || got.Lineage != r.Expected.Lineage {
		t.Fatal("current terminal recovery not verified", e)
	}
	deny := func(bad wirepeer.RoadmapACPWithdrawalRecoveryContext) {
		if _, e := wirepeer.VerifyRoadmapACPWithdrawalRecovery(bad); e == nil {
			t.Fatal("invalid current withdrawal proof accepted")
		}
	}
	bad := r
	bad.Commit.Anchor.Checkpoint[0] ^= 1
	deny(bad)
	bad = r
	bad.Commit.SourcePin[0] ^= 1
	deny(bad)
	bad = r
	bad.Receipt.Body.Decision.Owner[0] ^= 1
	deny(bad)
	bad = r
	bad.Expected.SourceRevision--
	deny(bad)
	bad = r
	bad.SourceHeadRevision = r.Expected.SourceRevision - 1
	deny(bad)
	bad = r
	bad.SourceWithdrawalDir = filepath.Join(r.SourceWithdrawalDir, "absent")
	deny(bad)
	fmt.Println("NBSR_CURRENT_WITHDRAWAL_VERIFIED")
}
func exerciseRoadmapWithdrawalRecoveryProcess(ctx context.Context, r wirepeer.RoadmapACPWithdrawalRecoveryContext) error {
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	raw, e := json.Marshal(r)
	if e != nil {
		return e
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestACPWithdrawalRecoverySubprocessWorker$", "-test.count=1")
	cmd.Env = append(os.Environ(), roadmapWithdrawalRecoveryChild+"=1", "GORACE=atexit_sleep_ms=0")
	cmd.Stdin = bytes.NewReader(raw)
	out, e := cmd.CombinedOutput()
	if e != nil || !bytes.Contains(out, []byte("NBSR_CURRENT_WITHDRAWAL_VERIFIED\n")) {
		return fmt.Errorf("current withdrawal child verifier failed: %w", ErrBindingMismatch)
	}
	return nil
}

func TestRetentionJoinedAnchorCommitGate(t *testing.T) { testRoadmapSharedACPRetentionGate(t) }

func testRoadmapSharedACPRetentionGate(t *testing.T) {
	testRoadmapSharedACPGrantSelectiveWithdrawal(t, true, false, false, false, false, false, true)
}

const compactPromotionPublicChild = "NBSR_COMPACT_PROMOTION_PUBLIC_CHILD"

type compactPromotionPublicInput struct {
	Recovery wirepeer.RoadmapCompactV3RecoveryContext
	Expected wirepeer.RoadmapCompactV3Reservations
}

func exerciseCompactV3PromotionPublic(ctx context.Context, r wirepeer.RoadmapCompactV3RecoveryContext, st wirepeer.RoadmapCompactV3Reservations) error {
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	raw, e := json.Marshal(compactPromotionPublicInput{r, st})
	if e != nil {
		return e
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestCompactV3PromotionPublicChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), compactPromotionPublicChild+"=1", "GORACE=atexit_sleep_ms=0")
	cmd.Stdin = bytes.NewReader(raw)
	out, e := cmd.CombinedOutput()
	if e != nil || !bytes.Contains(out, []byte("NBSR_COMPACT_PROMOTION_PUBLIC_VERIFIED")) {
		return fmt.Errorf("compact promotion public verifier: %w", ErrBindingMismatch)
	}
	return nil
}
func TestCompactV3PromotionPublicChild(t *testing.T) {
	if os.Getenv(compactPromotionPublicChild) != "1" {
		t.Skip("worker only")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 32769))
	var in compactPromotionPublicInput
	if e != nil || len(raw) > 32768 || json.Unmarshal(raw, &in) != nil {
		t.Fatal("public input")
	}
	got, e := wirepeer.ReadRoadmapCompactV3Promotion(in.Recovery)
	if e != nil || got != in.Expected || (got.Revision != 5 && got.Revision != 4 && got.Revision != 13 && got.Revision != 15 && got.Revision != 19) {
		t.Fatal("typed public recovery", e)
	}
	wrong := in.Recovery
	wrong.Expected[0] ^= 1
	if _, e = wirepeer.ReadRoadmapCompactV3Promotion(wrong); e == nil {
		t.Fatal("wrong expected anchor")
	}
	wrong = in.Recovery
	wrong.Profile.Policy[0] ^= 1
	if _, e = wirepeer.ReadRoadmapCompactV3Promotion(wrong); e == nil {
		t.Fatal("wrong profile")
	}
	fmt.Println("NBSR_COMPACT_PROMOTION_PUBLIC_VERIFIED")
}

// Same-host signed clock negative is intentionally synthetic. Positive uses
// actual elapsed expiry and independently held source and gateway heads.
func exerciseCompactV3ActualRetirement(ctx context.Context, store *desktopMultiPolicyStore, r wirepeer.RoadmapCompactV3RecoveryContext, st wirepeer.RoadmapCompactV3Reservations, expectedGate [32]byte, retention *retentionAnchor, retained retentionAnchorHead, clock retentionClockProvider, clockKey ed25519.PrivateKey, sequence *uint64) error {
	f, e := store.floor.Load(ctx, store.floor.sourceOperator, store.floor.profile)
	if e != nil || f.Generation != retained.Body.SourceRevision || f.Checkpoint != retained.Body.SourceCheckpoint {
		return ErrFloorInvalid
	}
	head := wirepeer.RoadmapACPRetentionHeadV2{Floor: wirepeer.RoadmapACPRetentionFloorV2{SourceOperator: f.SourceOperator, Profile: f.Profile, Generation: uint64(f.Generation), Checkpoint: [32]byte(f.Checkpoint), SignedEvidence: f.SignedEvidence}, Pin: retained.Pin}
	for i := 0; i < int(r.Profile.OwnerCount); i++ {
		row := st.Owners[i]
		x := wirepeer.RoadmapCompactV3RetirementContext{Gateway: r, Owner: row.Owner, Source: head}
		ch := retentionClockChallenge{Scope: r.Profile.Scope, PriorPin: head.Pin, SourceRevision: f.Generation, SourceCheckpoint: f.Checkpoint}
		if _, e = rand.Read(ch.Nonce[:]); e != nil {
			return e
		}
		early := func(_ context.Context, c retentionClockChallenge) (retentionClockSample, error) {
			*sequence++
			sample := retentionClockSample{Challenge: c, Sequence: *sequence, Lower: row.HistoryMeta[0].Deadline - 1, Upper: row.HistoryMeta[0].Deadline}
			sample.Signature = [64]byte(ed25519.Sign(clockKey, retentionClockSigningBytes(sample)))
			return sample, nil
		}
		read, e := retention.freshReadback(ctx, ch, early)
		if e != nil {
			return fmt.Errorf("early signed clock fixture: %w", e)
		}
		raw, e := json.Marshal(read)
		if e != nil {
			return e
		}
		x.Challenge = wirepeer.RoadmapACPRetentionChallengeV2{Scope: ch.Scope, PriorPin: ch.PriorPin, Nonce: ch.Nonce, SourceRevision: uint64(ch.SourceRevision), SourceCheckpoint: [32]byte(ch.SourceCheckpoint)}
		if _, e = wirepeer.VerifyRoadmapACPRetentionV2(wirepeer.RoadmapACPRetentionConfigV2{Scope: r.Profile.Scope, SourceOperator: r.Profile.SourceOperator, Profile: r.Profile.SourceProfile, SourcePin: r.Profile.Source, AnchorPin: r.Profile.Anchor, ClockPin: r.Profile.Clock}, head, head.Floor.Generation, x.Challenge, raw, st.ClockFloor); e != nil {
			return fmt.Errorf("early clock is not genuine: %w", e)
		}
		if _, e = store.signCompactV3Retirement(ctx, x, raw, expectedGate, retained.Pin); e == nil {
			return ErrInvalidAuthority
		}
		if _, e = rand.Read(ch.Nonce[:]); e != nil {
			return e
		}
		x.Challenge.Nonce = ch.Nonce
		read, e = retention.freshReadback(ctx, ch, clock)
		if e != nil {
			return e
		}
		raw, e = json.Marshal(read)
		if e != nil {
			return e
		}
		proof, e := store.signCompactV3Retirement(ctx, x, raw, expectedGate, retained.Pin)
		if e != nil {
			return fmt.Errorf("actual retirement signing: %w", e)
		}
		if e = wirepeer.VerifyRoadmapCompactV3Retirement(x, raw, proof); e != nil {
			return e
		}
		if proof.Body.RetiredGeneration != 2 || proof.Body.CurrentGeneration != 4 || proof.Body.Retired != row.History[0].Reference || proof.Body.Current != row.Lineage.Current || proof.Body.Clock.Lower < row.HistoryMeta[0].Deadline {
			return ErrBindingMismatch
		}
		bad := x
		bad.Challenge.Nonce[0] ^= 1
		if wirepeer.VerifyRoadmapCompactV3Retirement(bad, raw, proof) == nil {
			return ErrInvalidAuthority
		}
		bad = x
		bad.Owner = st.Owners[1-i].Owner
		if wirepeer.VerifyRoadmapCompactV3Retirement(bad, raw, proof) == nil {
			return ErrInvalidAuthority
		}
		bad = x
		bad.Gateway.Expected[0] ^= 1
		if wirepeer.VerifyRoadmapCompactV3Retirement(bad, raw, proof) == nil {
			return ErrInvalidAuthority
		}
		bad = x
		bad.Source.Pin[0] ^= 1
		if wirepeer.VerifyRoadmapCompactV3Retirement(bad, raw, proof) == nil {
			return ErrInvalidAuthority
		}
		bad = x
		bad.Source.Floor.Generation--
		if wirepeer.VerifyRoadmapCompactV3Retirement(bad, raw, proof) == nil {
			return ErrInvalidAuthority
		}
		badProof := proof
		badProof.Signature[0] ^= 1
		if wirepeer.VerifyRoadmapCompactV3Retirement(x, raw, badProof) == nil {
			return ErrInvalidAuthority
		}
		badProof = proof
		badProof.Body.Retired = row.Latest.Reference
		if wirepeer.VerifyRoadmapCompactV3Retirement(x, raw, badProof) == nil {
			return ErrInvalidAuthority
		}
		wrong := expectedGate
		wrong[0] ^= 1
		if _, e = store.signCompactV3Retirement(ctx, x, raw, wrong, retained.Pin); e == nil {
			return ErrInvalidAuthority
		}
		after, e := wirepeer.ReadRoadmapCompactV3Promotion(r)
		if e != nil || after != st {
			return ErrBindingMismatch
		}
		if e = exerciseCompactV3RetirementPublic(ctx, x, raw, proof); e != nil {
			return e
		}
	}
	after, e := store.floor.Load(ctx, store.floor.sourceOperator, store.floor.profile)
	if e != nil || after.Generation != f.Generation || after.Checkpoint != f.Checkpoint {
		return ErrBindingMismatch
	}
	return nil
}

const compactRetirementPublicChild = "NBSR_SYNTHETIC_COMPACT_RETIREMENT_PUBLIC"

type compactRetirementPublicInput struct {
	Context  wirepeer.RoadmapCompactV3RetirementContext
	Readback []byte
	Proof    wirepeer.RoadmapCompactV3RetirementProof
}

func exerciseCompactV3RetirementPublic(ctx context.Context, x wirepeer.RoadmapCompactV3RetirementContext, raw []byte, proof wirepeer.RoadmapCompactV3RetirementProof) error {
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	input, e := json.Marshal(compactRetirementPublicInput{x, raw, proof})
	if e != nil {
		return e
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestCompactV3RetirementPublicChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), compactRetirementPublicChild+"=1", "GORACE=atexit_sleep_ms=0")
	cmd.Stdin = bytes.NewReader(input)
	out, e := cmd.CombinedOutput()
	if e != nil || !bytes.Contains(out, []byte("NBSR_COMPACT_RETIREMENT_PUBLIC_VERIFIED")) {
		return ErrBindingMismatch
	}
	return nil
}
func TestCompactV3RetirementPublicChild(t *testing.T) {
	if os.Getenv(compactRetirementPublicChild) != "1" {
		t.Skip("worker only")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 32769))
	var in compactRetirementPublicInput
	if e != nil || len(raw) > 32768 || json.Unmarshal(raw, &in) != nil {
		t.Fatal("public input")
	}
	if e = wirepeer.VerifyRoadmapCompactV3Retirement(in.Context, in.Readback, in.Proof); e != nil {
		t.Fatal("public disposal proof", e)
	}
	wrong := in.Context
	wrong.Challenge.Nonce[0] ^= 1
	if wirepeer.VerifyRoadmapCompactV3Retirement(wrong, in.Readback, in.Proof) == nil {
		t.Fatal("wrong nonce")
	}
	fmt.Println("NBSR_COMPACT_RETIREMENT_PUBLIC_VERIFIED")
}

const compactPendingPublicChild = "NBSR_SYNTHETIC_COMPACT_PENDING_PUBLIC"

type compactPendingPublicInput struct {
	Dir                        string
	Old                        wirepeer.RoadmapCompactV3RecoveryContext
	Owner, SourceHead, Pending [32]byte
	PriorRevision              uint64
	CASDir                     string
	CASPin                     [32]byte
}

func exerciseCompactPendingPublic(ctx context.Context, in compactPendingPublicInput) error {
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	raw, e := json.Marshal(in)
	if e != nil {
		return e
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestCompactV3PendingPublicChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), compactPendingPublicChild+"=1", "GORACE=atexit_sleep_ms=0")
	cmd.Stdin = bytes.NewReader(raw)
	out, e := cmd.CombinedOutput()
	if e != nil || !bytes.Contains(out, []byte("NBSR_COMPACT_PENDING_PUBLIC_VERIFIED")) {
		return ErrBindingMismatch
	}
	return nil
}
func TestCompactV3PendingPublicChild(t *testing.T) {
	if os.Getenv(compactPendingPublicChild) != "1" {
		t.Skip("worker only")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 32769))
	var in compactPendingPublicInput
	if e != nil || len(raw) > 32768 || json.Unmarshal(raw, &in) != nil {
		t.Fatal("public input")
	}
	rec, st, e := verifySourceV3PreparedPublished(in.Dir, in.Old, in.Owner, in.SourceHead, in.Pending, in.PriorRevision)
	if e != nil || st.Revision != in.PriorRevision+1 || rec.Body.Candidate == in.Old.Expected {
		t.Fatal("public pending recovery", e)
	}
	if _, e = wirepeer.ReadRoadmapCompactV3Promotion(in.Old); e == nil {
		t.Fatal("old pin still accepted")
	}
	bad := in.Pending
	bad[0] ^= 1
	if _, _, e = verifySourceV3PreparedPublished(in.Dir, in.Old, in.Owner, in.SourceHead, bad, in.PriorRevision); e == nil {
		t.Fatal("wrong pending pin")
	}
	if in.CASDir != "" {
		profile, e := wirepeer.RoadmapCompactV3ProfilePin(in.Old.Profile)
		if e != nil {
			t.Fatal(e)
		}
		journal := sourceV3CAS{dir: in.CASDir, profile: profile, source: in.Old.Profile.Source}
		signed, e := journal.read(in.CASPin)
		stateBytes, _ := json.Marshal(st)
		if e != nil || signed.Body.Accepted.Pin != in.Old.Expected || signed.Body.Accepted.Revision != in.PriorRevision ||
			signed.Body.Pending.Owner != in.Owner || signed.Body.Pending.Record != in.Pending || signed.Body.Pending.Candidate.Pin != rec.Body.Candidate || signed.Body.Pending.Candidate.State != sha256.Sum256(stateBytes) || signed.Body.Pending.Candidate.Revision != st.Revision {
			t.Fatal("public source CAS", e)
		}
		bad := in.CASPin
		bad[0] ^= 1
		if _, e = journal.read(bad); e == nil {
			t.Fatal("bad source CAS pin")
		}
	}
	fmt.Println("NBSR_COMPACT_PENDING_PUBLIC_VERIFIED")
}

const compactNormalPublicChild = "NBSR_SYNTHETIC_COMPACT_NORMAL_PUBLIC"

type compactNormalPublicInput struct {
	Dir     string
	Pin     [32]byte
	Gateway wirepeer.RoadmapCompactV3RecoveryContext
	State   wirepeer.RoadmapCompactV3Reservations
	Old     *wirepeer.RoadmapCompactV3RecoveryContext
	Retire  bool
}

func exerciseCompactV3NormalPublic(ctx context.Context, in compactNormalPublicInput) error {
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	raw, e := json.Marshal(in)
	if e != nil {
		return e
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestCompactV3NormalPublicChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), compactNormalPublicChild+"=1", "GORACE=atexit_sleep_ms=0")
	cmd.Stdin = bytes.NewReader(raw)
	out, e := cmd.CombinedOutput()
	if e != nil || !bytes.Contains(out, []byte("NBSR_COMPACT_NORMAL_PUBLIC_VERIFIED")) {
		return ErrBindingMismatch
	}
	return nil
}
func TestCompactV3NormalPublicChild(t *testing.T) {
	if os.Getenv(compactNormalPublicChild) != "1" {
		t.Skip("worker only")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 32769))
	var in compactNormalPublicInput
	if e != nil || len(raw) > 32768 || json.Unmarshal(raw, &in) != nil {
		t.Fatal("public input")
	}
	profile, e := wirepeer.RoadmapCompactV3ProfilePin(in.Gateway.Profile)
	if e != nil {
		t.Fatal(e)
	}
	j := sourceV3CAS{dir: in.Dir, profile: profile, source: in.Gateway.Profile.Source}
	if in.Old != nil {
		if in.Retire {
			record, st, e := verifySourceV3RetireCAS(j, in.Pin, *in.Old)
			if e != nil || record.Body.Candidate != in.Gateway.Expected || st != in.State {
				t.Fatal("public pending retirement", e)
			}
			fmt.Println("NBSR_COMPACT_NORMAL_PUBLIC_VERIFIED")
			return
		}
		next, st, pending, e := verifySourceV3NormalRecovery(j, in.Pin, *in.Old)
		if e != nil || !pending || next != in.Gateway || st != in.State {
			t.Fatal("public pending recovery", e)
		}
		fmt.Println("NBSR_COMPACT_NORMAL_PUBLIC_VERIFIED")
		return
	}
	signed, e := j.read(in.Pin)
	if e != nil || signed.Body.PendingSlot != 0 || signed.Body.Accepted != normalV3Head(in.Gateway.Expected, in.State) {
		t.Fatal("source CAS", e)
	}
	record, e := j.readSlot(signed.Body.LastSlot, signed.Body.Last.Record)
	if e != nil {
		t.Fatal(e)
	}
	var envelope sourceV3NormalRecord
	if json.Unmarshal(record, &envelope) != nil {
		t.Fatal("envelope")
	}
	verified, st, e := verifySourceV3NormalRecord(in.Gateway.Profile, envelope.Body.Prior, signed.Body.Last, record)
	if e != nil || st != in.State || verified.Body.Candidate != signed.Body.Accepted {
		t.Fatal("signed candidate", e)
	}
	got, e := wirepeer.ReadRoadmapCompactV3Promotion(in.Gateway)
	if e != nil || got != in.State {
		t.Fatal("actual gateway", e)
	}
	bad := in.Pin
	bad[0] ^= 1
	if _, e = j.read(bad); e == nil {
		t.Fatal("wrong external pin")
	}
	fmt.Println("NBSR_COMPACT_NORMAL_PUBLIC_VERIFIED")
}
