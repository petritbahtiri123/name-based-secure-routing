import json
import os
import subprocess
import sys
from pathlib import Path


import pytest

from scripts.ci.check import command_groups, run_command, validate_workflow


def test_composed_kar_checker_is_selected_and_runs_without_pythonpath():
    root = Path(__file__).resolve().parents[2]
    command = next(c for c in command_groups("python-protocol") if c.name == "connector-kar-positive")
    assert command.argv[1:] == ("-m", "scripts.check_connector_kar_positive", "--check")
    env = {key: value for key, value in os.environ.items() if key.upper() != "PYTHONPATH"}
    result = subprocess.run(command.argv, cwd=root / command.cwd, env=env,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "4 positive, 18 negative; supplied test trust only" in result.stdout


def test_isolated_genesis_kar_target_selected_without_live_execution():
    rust = next(c for c in command_groups("rust") if c.name == "rust-connector")
    assert rust.argv.count("connector_kar") == 1
    assert rust.argv.count("connector_genesis") == 1
    assert "--ignored" not in rust.argv
    registry = json.loads(Path("docs/protocol/registries/connector-registration-development-v1.json").read_text())
    assert registry["runtime_authorized"] is False
    assert registry["live_trust_authorized"] is False


def test_inclusion_persistence_ci_is_memory_only():
    command = next(c for c in command_groups("python-protocol") if c.name == "inclusion-persistence-local")
    assert command.argv[1:] == (
        "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/federation/test_inclusion_persistence.py",
    )


def test_connected_authority_local_vectors_and_target_are_selected():
    rust = next(c for c in command_groups("rust") if c.name == "rust-connector")
    assert rust.argv.count("connector_authority") == 1
    vectors = next(c for c in command_groups("python-protocol") if c.name == "connected-authority-vectors")
    assert vectors.argv[1:] == ("-m", "scripts.check_connected_authority_vectors", "--check")
    assert "--ignored" not in rust.argv


def test_quick_profiles_are_bounded_and_do_not_run_ignored_soak():
    for profile in ("python-core", "python-protocol", "rust", "go", "node"):
        commands = command_groups(profile)
        assert commands
        assert all("--ignored" not in cmd.argv for cmd in commands)
    go_tests = {cmd.name: cmd for cmd in command_groups("go") if cmd.name.endswith("test")}
    stage11 = go_tests.pop("go-stage11-development-test")
    assert stage11.cwd == "interop/nbsr-go-peer"
    assert stage11.argv == (
        "go", "test", "-mod=readonly", "-p=2", "-count=1",
        "-tags=connector_development,stage6_quic,stage11_quic", "-timeout=60s", "./wirepeer",
    )
    https_multi = go_tests.pop("go-multi-client-https-lab-test")
    assert https_multi.argv[1:] == ("-B", "scripts/ci/check_multi_pairing.py")
    multi = go_tests.pop("go-multi-client-desktop-lab-test")
    assert multi.cwd == "interop/nbsr-go-peer"
    assert "-run=^TestSplitMulti" in multi.argv
    compaction = go_tests.pop("go-acp-compaction-model-test")
    assert compaction.cwd == "interop/nbsr-go-peer"
    assert compaction.argv == (
        "go", "test", "-mod=readonly", "-p=2", "-count=1", "-parallel=1",
        "-tags=connector_development,stage6_quic,stage11_quic,roadmap_join,roadmap_fixture,nbsr_live_enrollment_lab",
        "-run=^TestSplitCompactModel", "-timeout=60s", "./wirepeer",
    )
    compact_v3 = go_tests.pop("go-acp-compact-v3-reservations-test")
    assert compact_v3.cwd == "interop/nbsr-go-peer"
    assert compact_v3.argv == (
        "go", "test", "-mod=readonly", "-p=2", "-count=1",
        "-tags=connector_development,stage6_quic,stage11_quic,roadmap_join,roadmap_fixture,nbsr_live_enrollment_lab",
        "-run=^(TestCompactV3(ProfileIsolation|RevisionAndTerminalReserve|ProtectedReservationStore|StoreConcurrentCAS|ExternalAnchorRejectsInvalidResponse|TypedPromotionTransition|TypedTerminalByteReserve|ReplayExactCodec|ReplayBound|ReplayStageKeepsPinnedPrefix|ReplaySignedCheckpoint|PublishedConfirmationFence|AdmissionNoImplicitBootstrap)|TestOwnedWirepeerTestDirCanonicalPrivate)$",
        "-timeout=30s", "./wirepeer",
    )
    authority_v3 = go_tests.pop("go-acp-authority-v3-boundary-test")
    assert authority_v3.cwd == "interop/nbsr-go-peer"
    assert authority_v3.argv == (
        "go", "test", "-mod=readonly", "-p=2", "-count=1",
        "-tags=connector_development,stage6_quic,stage11_quic,roadmap_join,roadmap_fixture,nbsr_live_enrollment_lab",
        "-run=^TestAuthorityV3(DurableRevisionBoundary|ActualStaticBeyondLegacyBoundary|ActualBoundSessions|ActualBoundTerminalPersistenceFailure|ReplayStorageBound)$",
        "-timeout=55s", "./wirepeer",
    )
    authority_v3_renewal = go_tests.pop("go-acp-authority-v3-renewal-test")
    assert authority_v3_renewal.cwd == "interop/nbsr-go-peer"
    assert authority_v3_renewal.argv == (
        "go", "test", "-mod=readonly", "-p=2", "-count=1",
        "-tags=connector_development,stage6_quic,stage11_quic,roadmap_join,roadmap_fixture,nbsr_live_enrollment_lab",
        "-run=^TestAuthorityV3ActualRenewable(Fixture|MissingACK|LateACK)$",
        "-timeout=120s", "./wirepeer",
    )
    authority_v3_real = go_tests.pop("go-acp-authority-v3-real-joined-test")
    assert authority_v3_real.cwd == "client/nbsr-go-client"
    assert authority_v3_real.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=60s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestAuthorityV3ActualJoinedACP$", "./internal/authority",
    )
    authority_v3_scale = go_tests.pop("go-acp-authority-v3-real-beyond256-test")
    assert authority_v3_scale.cwd == "client/nbsr-go-client"
    assert authority_v3_scale.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=180s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestAuthorityV3ActualACPBeyond256$", "./internal/authority",
    )
    authority_v3_pending = go_tests.pop("go-acp-authority-v3-real-pending-recovery-test")
    assert authority_v3_pending.cwd == "client/nbsr-go-client"
    assert authority_v3_pending.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=120s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestAuthorityV3ActualACP(PreparedMissingACK|CommittedLateACK)$", "./internal/authority",
    )
    authority_v3_wide = go_tests.pop("go-acp-authority-v3-wide-boundary-test")
    assert authority_v3_wide.cwd == "interop/nbsr-go-peer"
    assert authority_v3_wide.argv == (
        "go", "test", "-mod=readonly", "-p=2", "-count=1",
        "-tags=connector_development,stage6_quic,stage11_quic,roadmap_join,roadmap_fixture,nbsr_live_enrollment_lab",
        "-run=^TestAuthorityV3Wide(ProfileIsolation|ReplayStorageBound)$",
        "-timeout=60s", "./wirepeer",
    )
    authority_v3_wide_real = go_tests.pop("go-acp-authority-v3-wide-real-test")
    assert authority_v3_wide_real.cwd == "client/nbsr-go-client"
    assert authority_v3_wide_real.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=180s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestAuthorityV3ActualACPWide30$", "./internal/authority",
    )
    authority_v3_stream64 = go_tests.pop("go-acp-authority-v3-stream64-boundary-test")
    assert authority_v3_stream64.cwd == "interop/nbsr-go-peer"
    assert authority_v3_stream64.argv == (
        "go", "test", "-mod=readonly", "-p=2", "-count=1",
        "-tags=connector_development,stage6_quic,stage11_quic,roadmap_join,roadmap_fixture,nbsr_live_enrollment_lab",
        "-run=^TestAuthorityV3Stream64(ProfileIsolation|CreditBounds|ConcurrentCredit)$",
        "-timeout=30s", "./wirepeer",
    )
    authority_v3_stream64_real = go_tests.pop("go-acp-authority-v3-stream64-real-test")
    assert authority_v3_stream64_real.cwd == "client/nbsr-go-client"
    assert authority_v3_stream64_real.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=120s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestAuthorityV3ActualACPStream64$", "./internal/authority",
    )
    authority_v3_refill = go_tests.pop("go-acp-authority-v3-refill-window-test")
    assert authority_v3_refill.cwd == "interop/nbsr-go-peer"
    assert authority_v3_refill.argv == (
        "go", "test", "-mod=readonly", "-p=2", "-count=1",
        "-tags=connector_development,stage6_quic,stage11_quic,roadmap_join,roadmap_fixture,nbsr_live_enrollment_lab",
        "-run=^(TestAuthorityV3(Refill(Window|Concurrent|Wire|ProfileAndLifetimeBound)|ElapsedScheduleBound|Commissioned(ProfileDefaultDeny|FirstGrantCAS|ConcurrentAndReserve|ActualGate|OpaqueSourceSigner))|TestCommissionedGatewayRuntimeLaunch)$",
        "-timeout=30s", "./wirepeer",
    )
    authority_v3_refill_real = go_tests.pop("go-acp-authority-v3-refill-real-test")
    assert authority_v3_refill_real.cwd == "client/nbsr-go-client"
    assert authority_v3_refill_real.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=120s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^(TestAuthorityV3Actual(ACPRefill(WrongControl|LostGrant)?|ACPCommissioned)|TestCommissioned(SourceReadbackRaceAndRoster|RuntimeAuthenticatedDecisions|ProtectedIssuerBytes|SourceWorkerProcess))$", "./internal/authority",
    )
    if sys.platform == "linux":
        gateway_process = go_tests.pop("go-acp-commissioned-gateway-process-test")
        assert gateway_process.cwd == "client/nbsr-go-client"
        assert "-run=^TestCommissioned(GatewaySourceProcess|SourceBinaryBootstrap|LiveSourceBootstrap|GatewayIPCClient|GatewayBinaryBootstrap|PairFrames|ActiveAdminSignature|PreEnrollment(RealMTLS|OperatorProof|Bounds)|Launcher(WorkerPins|RejectsStaleAndWrongRoles))$" in gateway_process.argv
        assert "./cmd/nbsr-commissioned-source-lab" in gateway_process.argv
        assert "./cmd/nbsr-commissioned-gateway-lab" in gateway_process.argv
        assert "-timeout=100s" in gateway_process.argv
    else:
        assert "go-acp-commissioned-gateway-process-test" not in go_tests
    restart = go_tests.pop("go-roadmap-lab-restart-test")
    assert restart.cwd == "interop/nbsr-go-peer"
    assert restart.argv == (
        "go", "test", "-mod=readonly", "-p=2", "-count=1",
        "-tags=connector_development,stage6_quic,stage11_quic,roadmap_join,roadmap_restart_lab",
        "-run=^TestRoadmapLabRestart", "-timeout=45s", "./wirepeer",
    )
    roadmap = go_tests.pop("go-roadmap-enrollment-revocation-test")
    assert roadmap.cwd == "client/nbsr-go-client"
    assert roadmap.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=60s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestRoadmap", "-skip=^TestRoadmapSharedACP(ColdRestartFreshGrant|CommitStorageFailure)$", "./internal/authority",
    )
    cold = go_tests.pop("go-roadmap-acp-cold-restart-test")
    assert cold.cwd == "client/nbsr-go-client"
    assert cold.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=30s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestRoadmapSharedACPColdRestartFreshGrant$", "./internal/authority",
    )
    source_commit = go_tests.pop("go-roadmap-acp-source-commit-test")
    assert source_commit.cwd == "client/nbsr-go-client"
    assert source_commit.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=30s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestRoadmapSharedACPCommitStorageFailure$", "./internal/authority",
    )
    retention = go_tests.pop("go-roadmap-retention-joined-test")
    assert retention.cwd == "client/nbsr-go-client"
    assert retention.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=45s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestRetention(JoinedAnchorCommitGate|V2OutsideConfirmation|DurableClockRestart)$", "./internal/authority",
    )
    late = go_tests.pop("go-roadmap-retention-v2-late-test")
    assert late.cwd == "client/nbsr-go-client"
    assert late.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=30s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestRetentionV2LateConfirmationWithdrawal$", "./internal/authority",
    )
    prepared = go_tests.pop("go-roadmap-retention-v2-prepared-test")
    assert prepared.cwd == "client/nbsr-go-client"
    assert prepared.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=30s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestRetentionV2PreparedWithdrawal$", "./internal/authority",
    )
    expiry = go_tests.pop("go-roadmap-retention-v2-expiry-test")
    assert expiry.cwd == "client/nbsr-go-client"
    assert expiry.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=45s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestRetentionV2(PreparedExpiry|CommittedExpiry)$", "./internal/authority",
    )
    anchor_gateway = go_tests.pop("go-roadmap-retention-v2-gateway-anchor-test")
    assert anchor_gateway.cwd == "client/nbsr-go-client"
    assert anchor_gateway.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=45s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestRetention(GatewayEvidenceV2|V2GatewayAnchorActivation|V2GatewayAnchorRejectsBadProof)$", "./internal/authority",
    )
    anchor_storage = go_tests.pop("go-roadmap-retention-v2-gateway-anchor-storage-test")
    assert anchor_storage.cwd == "client/nbsr-go-client"
    assert anchor_storage.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=30s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestRetentionV2GatewayAnchorStoreUnavailable$", "./internal/authority",
    )
    anchor_timeout = go_tests.pop("go-roadmap-retention-v2-gateway-provider-timeout-test")
    assert anchor_timeout.cwd == "client/nbsr-go-client"
    assert anchor_timeout.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=30s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestRetentionV2GatewayAnchorProviderTimeout$", "./internal/authority",
    )
    compact_v3_acp = go_tests.pop("go-acp-compact-v3-actual-evidence-test")
    assert compact_v3_acp.cwd == "client/nbsr-go-client"
    assert compact_v3_acp.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=30s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestCompactV3ActualACPEvidence$", "./internal/authority",
    )
    compact_v3_promotion = go_tests.pop("go-acp-compact-v3-durable-promotion-test")
    assert compact_v3_promotion.cwd == "client/nbsr-go-client"
    assert compact_v3_promotion.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=30s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestCompactV3ActualDurablePromotion$", "./internal/authority",
    )
    compact_v3_normal = go_tests.pop("go-acp-compact-v3-normal-source-confirmation-test")
    assert compact_v3_normal.cwd == "client/nbsr-go-client"
    assert compact_v3_normal.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=35s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestCompactV3ActualAnchorReadbackConfirmation$", "./internal/authority",
    )
    compact_v3_unified = go_tests.pop("go-acp-compact-v3-unified-source-test")
    assert compact_v3_unified.cwd == "client/nbsr-go-client"
    assert compact_v3_unified.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=75s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestCompactV3ActualUnifiedSourceCAS$", "./internal/authority",
    )
    compact_v3_admission = go_tests.pop("go-acp-compact-v3-mandatory-admission-test")
    assert compact_v3_admission.cwd == "client/nbsr-go-client"
    assert compact_v3_admission.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=55s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestCompactV3Actual(MandatoryAdmission|StaleAdmissionDenial)$", "./internal/authority",
    )
    compact_v3_unified_admission = go_tests.pop("go-acp-compact-v3-unified-admission-test")
    assert compact_v3_unified_admission.cwd == "client/nbsr-go-client"
    assert compact_v3_unified_admission.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=75s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestCompactV3ActualUnifiedAdmission$", "./internal/authority",
    )
    compact_v3_three = go_tests.pop("go-acp-compact-v3-three-promotions-test")
    assert compact_v3_three.cwd == "client/nbsr-go-client"
    assert compact_v3_three.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=55s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestCompactV3ActualThreePromotions$", "./internal/authority",
    )
    compact_v3_atomic = go_tests.pop("go-acp-compact-v3-atomic-retirement-test")
    assert compact_v3_atomic.cwd == "client/nbsr-go-client"
    assert compact_v3_atomic.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=55s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestCompactV3ActualAtomicRetirement$", "./internal/authority",
    )
    compact_v3_fourth = go_tests.pop("go-acp-compact-v3-fourth-after-retirement-test")
    assert compact_v3_fourth.cwd == "client/nbsr-go-client"
    assert compact_v3_fourth.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=70s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestCompactV3ActualFourthAfterRetirement$", "./internal/authority",
    )
    compact_v3_lost = go_tests.pop("go-acp-compact-v3-lost-retirement-confirmation-test")
    assert compact_v3_lost.cwd == "client/nbsr-go-client"
    assert compact_v3_lost.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=55s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestCompactV3(ActualLostRetirementConfirmation|SourceCAS|SourceCASInterruptedPrepare|SourceCASGenesis)$", "./internal/authority",
    )
    compact_v3_fault = go_tests.pop("go-acp-compact-v3-promotion-provider-failure-test")
    assert compact_v3_fault.cwd == "client/nbsr-go-client"
    assert compact_v3_fault.argv == (
        "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
        "-timeout=30s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
        "-run=^TestCompactV3ActualPromotionProviderFailure$", "./internal/authority",
    )
    anchored = go_tests.pop("go-desktop-anchored-authority-test")
    assert anchored.cwd == "client/nbsr-go-client"
    desktop = go_tests.pop("go-desktop-private-worker-test")
    assert desktop.argv[1:] == ("-B", "scripts/ci/check_desktop_control.py")
    resolver = go_tests.pop("go-local-resolver-origin-test")
    assert resolver.argv[1:] == ("-B", "scripts/ci/check_local_operator.py", "--resolver",
                                 "--service", "inventory.nbsr.test", "--app", "inventory")
    local = go_tests.pop("go-local-operator-runtime-test")
    assert local.argv[1:] == ("-B", "scripts/ci/check_local_operator.py")
    from scripts.ci.check_local_operator import TARGET
    assert TARGET == "^TestInstalled(StartServesConfiguredOrigin|SelectiveLiveRevocation)$"
    expected = {
        ("client/nbsr-go-client", False),
        ("client/nbsr-go-client/demo", False),
        ("interop/nbsr-go-peer", False),
        ("verifiers/federation-go", False),
        ("deploy/isp-federation-poc/adapter", False),
        ("tools/demo-lab/fixturegen", False),
        ("interop/nbsr-go-peer", True),
        ("client/nbsr-go-client", True),
    }
    assert len(go_tests) == len(expected)
    assert {(cmd.cwd, "connector_development" in cmd.argv) for cmd in go_tests.values()} == expected
    assert "--ignored" in command_groups("soak")[0].argv


def test_go_roadmap_module_lock_step_quotes_powershell_argument():
    workflow = json.loads(Path(".github/workflows/ci.yml").read_text(encoding="utf-8"))
    script = next(s["run"] for s in workflow["jobs"]["go"]["steps"]
                  if s.get("name") == "Resolve and verify module locks")
    for verb in ("download", "verify"):
        assert f"go mod {verb} '-modfile=roadmap-join.mod'" in script.splitlines()


def test_failure_summary_contains_only_fixed_metadata():
    result = run_command("synthetic", [sys.executable, "-c", "raise SystemExit(7)"], Path.cwd(), 5)
    assert set(result) == {"check", "exit_code", "timed_out"}
    assert result == {"check": "synthetic", "exit_code": 7, "timed_out": False}
    assert "argv" not in json.dumps(result)



def _assert_proc_gone_or_exited(stat):
    try:
        contents = stat.read_text()
    except (FileNotFoundError, ProcessLookupError):
        # Reaping can remove procfs state before open or during the read itself.
        return
    # Linux fs/proc/array.c reports X (dead) as well as Z (zombie).
    # This checks non-liveness, not complete kernel-resource reclamation.
    assert contents.rsplit(") ", 1)[1].startswith(("Z ", "X "))


@pytest.mark.parametrize("error", [FileNotFoundError, ProcessLookupError])
def test_proc_disappearance_during_read_is_reaped(error):
    class DisappearingStat:
        def exists(self):
            return True

        def read_text(self):
            raise error("process reaped during read")

    _assert_proc_gone_or_exited(DisappearingStat())


@pytest.mark.parametrize("state", ["R", "S", "D", "T", "t", "P", "I", "W", "?", "XX", "XZ", "Zfoo"])
def test_proc_active_state_is_not_reaped(tmp_path, state):
    stat = tmp_path / "stat"
    stat.write_text(f"123 (child ) name) {state} 1 2 3")
    with pytest.raises(AssertionError):
        _assert_proc_gone_or_exited(stat)


@pytest.mark.parametrize("state", ["Z", "X"])
def test_proc_exited_state_is_not_live(tmp_path, state):
    stat = tmp_path / "stat"
    stat.write_text(f"123 (child ) name) {state} 1 2 3")
    _assert_proc_gone_or_exited(stat)


@pytest.mark.parametrize("error", [PermissionError, OSError])
def test_proc_unexpected_read_error_is_not_suppressed(error):
    class UnreadableStat:
        def exists(self):
            return True

        def read_text(self):
            raise error("unreadable stat")

    with pytest.raises(error):
        _assert_proc_gone_or_exited(UnreadableStat())


def test_proc_malformed_stat_is_not_reaped(tmp_path):
    stat = tmp_path / "stat"
    stat.write_text("invalid")
    with pytest.raises(IndexError):
        _assert_proc_gone_or_exited(stat)


def test_timeout_is_failure_and_reaps_descendant(tmp_path):
    pid_file = tmp_path / "child.pid"
    script = (
        "import subprocess,sys,time; from pathlib import Path; "
        "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); "
        "Path(sys.argv[1]).write_text(str(child.pid)); time.sleep(60)"
    )
    result = run_command("timeout", [sys.executable, "-c", script, str(pid_file)], Path.cwd(), 2)
    assert result["timed_out"]
    assert result["exit_code"] == 124
    pid = int(pid_file.read_text())
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        kernel.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        handle = kernel.OpenProcess(0x1000, False, pid)
        if handle:
            try:
                code = wintypes.DWORD()
                assert kernel.GetExitCodeProcess(handle, ctypes.byref(code))
                assert code.value != 259  # STILL_ACTIVE
            finally:
                kernel.CloseHandle(handle)
    else:
        stat = Path(f"/proc/{pid}/stat")
        # A killed orphan may still report Z (zombie) or X (dead) during reaping.
        _assert_proc_gone_or_exited(stat)


@pytest.mark.parametrize("final_cleanup_fails", [False, True])
def test_tree_cleanup_failure_still_reaps_and_records_timeout(monkeypatch, final_cleanup_fails):
    from scripts.ci import check

    class Process:
        pid = 123
        killed = False

        def wait(self, timeout):
            if not self.killed:
                raise subprocess.TimeoutExpired("synthetic", timeout)
            return -9

        def poll(self):
            return None

        def kill(self):
            self.killed = True
            if final_cleanup_fails:
                raise OSError("synthetic final cleanup failure")

    def fail(*args, **kwargs):
        raise OSError("synthetic cleanup failure")

    process = Process()
    monkeypatch.setattr(check.subprocess, "Popen", lambda *a, **kw: process)
    if os.name == "nt":
        monkeypatch.setattr(check.subprocess, "run", fail)
    else:
        monkeypatch.setattr(check.os, "killpg", fail)
    assert run_command("failure", ["unused"], Path.cwd(), 1) == {
        "check": "failure", "exit_code": 125, "timed_out": True,
    }
    assert process.killed


def test_validator_rejects_privileged_event():
    with pytest.raises(ValueError, match="event"):
        validate_workflow({"on": {"pull_request_target": {}}})


def test_go_job_budget_keeps_full_bounded_profile():
    workflow = json.loads(Path(".github/workflows/ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["go"]
    assert job["timeout-minutes"] == 30
    command = next(step for step in job["steps"] if step.get("name") == "Test and vet every Go module")
    assert command["run"] == "python scripts/ci/check.py go --timeout 300"


def test_checked_in_workflows_have_security_contract():
    paths = sorted(Path(".github/workflows").glob("*.yml"))
    assert {"ci.yml", "extended.yml", "demo-lab.yml", "performance-lab.yml"} <= {path.name for path in paths}
    for path in paths:
        validate_workflow(json.loads(path.read_text(encoding="utf-8")))


@pytest.mark.parametrize("filename,job_id", [
    ("ci.yml", "python"), ("ci.yml", "rust"), ("ci.yml", "go"),
    ("extended.yml", "extended"),
])
def test_job_environment_rejects_runner_context(filename, job_id):
    workflow = json.loads((Path(".github/workflows") / filename).read_text())
    workflow["jobs"][job_id].setdefault("env", {})["CACHE"] = "${{ runner.temp }}/cache"
    with pytest.raises(ValueError, match="runner context"):
        validate_workflow(workflow)


def test_node_cross_language_checks_install_constrained_python_dependencies():
    workflow = json.loads(Path(".github/workflows/ci.yml").read_text())
    steps = workflow["jobs"]["node-policy"]["steps"]
    install = next((i for i, step in enumerate(steps) if step.get("run") ==
                    "python -m pip install --constraint constraints/runtime.txt -e ."), None)
    verify = next(i for i, step in enumerate(steps) if step.get("name") == "Node independent verifiers")
    assert install is not None and install < verify


@pytest.mark.parametrize("mutation", ["permissions", "action", "credentials", "cache", "artifact"])
def test_security_contract_rejects_unsafe_workflow_mutations(mutation):
    workflow = json.loads(Path(".github/workflows/ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["python"]["steps"]
    if mutation == "permissions":
        workflow["permissions"]["contents"] = "write"
    elif mutation == "action":
        steps[0]["uses"] = "actions/checkout@main"
    elif mutation == "credentials":
        steps[0]["with"]["persist-credentials"] = True
    elif mutation == "cache":
        next(s for s in steps if s.get("uses", "").startswith("actions/cache/save@"))["if"] = "success()"
    else:
        next(s for s in steps if s.get("uses", "").startswith("actions/upload-artifact@"))["with"]["path"] = "**/*"
    with pytest.raises(ValueError):
        validate_workflow(workflow)


def test_federation_v2_commands_opt_in_explicitly():
    for profile, name in (("python-protocol", "federation-v2-vectors"), ("go", "go-federation-v2"), ("node", "node-federation-v2")):
        command = next(cmd for cmd in command_groups(profile) if cmd.name == name)
        index = command.argv.index("--version")
        assert command.argv[index + 1] == "federation-v0.1-development-v2"
        assert command.argv[-1].endswith("vectors/federation-v0.1-development-v2")


def test_connector_offline_suites_are_selected():
    core = command_groups("python-core")[0].argv
    for name in ("control_model", "federation_model", "registration_authority_offline", "authority_timer_offline"):
        assert f"tests/test_connector_{name}.py" in core
    assert "deploy/single-instance/test_package.py" in core
    assert "deploy/single-instance/test_validate_config.py" in core
    rust = next(c for c in command_groups("rust") if c.name == "rust-connector")
    for target in ("connector_control", "connector_registration", "connector_loopback"):
        assert target in rust.argv
    for kind in ("test", "vet"):
        go = next(c for c in command_groups("go") if c.name == f"go-connector-{kind}")
        assert "connector_development" in go.argv and "./connector" in go.argv
    assert any("scripts/verify_connector_registration_vectors.mjs" in c.argv for c in command_groups("node"))


def test_gateway_cli_process_contract_is_selected_with_its_neighbors():
    core = command_groups("python-core")[0].argv
    for name in ("cli", "plan", "profile", "verify", "journal"):
        assert core.count(f"tests/test_gateway_{name}.py") == 1


def test_native_signature_slice_and_python_oracle_are_selected_without_activation():
    rust = next(c for c in command_groups("rust") if c.name == "rust-connector")
    assert rust.argv.count("connector_signature") == 1
    oracle = next(c for c in command_groups("python-protocol") if c.name == "connector-signature-fixtures")
    assert oracle.argv[1:] == ("-m", "scripts.extract_connector_signature_fixtures", "--check")
    registry = json.loads(Path("docs/protocol/registries/connector-registration-development-v1.json").read_text())
    assert registry["runtime_authorized"] is False
    assert registry["live_trust_authorized"] is False


def test_connector_signature_ci_command_checks_fixtures_without_pythonpath():
    root = Path(__file__).resolve().parents[2]
    command = next(c for c in command_groups("python-protocol") if c.name == "connector-signature-fixtures")
    # A pytest import or an inherited repository PYTHONPATH must not hide a broken CLI.
    env = {key: value for key, value in os.environ.items() if key.upper() != "PYTHONPATH"}
    result = subprocess.run(command.argv, cwd=root / command.cwd, env=env,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "signature cases verified with Python; checked" in result.stdout


def test_normal_revocation_conformance_is_selected_without_runtime_activation():
    command = next(c for c in command_groups("python-protocol") if c.name == "normal-revocation-conformance")
    assert command.argv[1:] == ("-m", "scripts.normal_revocation_conformance", "--check")
    amendment = json.loads(Path("docs/protocol/registries/federation-v0.1-normal-revocation-conformance-v1.json").read_text())
    assert amendment["runtime_enabled"] is amendment["live_enabled"] is False


def test_revocation_inclusion_v2_selection_stays_local():
    command = next(c for c in command_groups("python-protocol") if c.name == "revocation-inclusion-v2")
    assert command.argv[1:] == ("-m", "scripts.revocation_inclusion_v2", "--check")
    amendment = json.loads(Path("docs/protocol/registries/revocation-inclusion-local-v2.json").read_text())
    assert amendment["runtime_enabled"] is amendment["live_enabled"] is False
    assert amendment["record_version"] == 2


def test_connector_loopback_is_manual_and_prebuilt():
    commands = command_groups("connector-loopback")
    assert "--no-run" in commands[0].argv
    assert "-c" in commands[1].argv
    assert "--ignored" in commands[2].argv and "--exact" in commands[2].argv
    workflow = json.loads(Path(".github/workflows/extended.yml").read_text())
    assert "connector-loopback" in workflow["on"]["workflow_dispatch"]["inputs"]["suite"]["options"]
    steps = workflow["jobs"]["extended"]["steps"]
    setup = next(s for s in steps if s.get("uses", "").startswith("actions/setup-go@"))
    assert setup["if"] == "github.event_name == 'push' || inputs.suite == 'connector-loopback'"
    assert setup["with"]["go-version"] == "1.26.5"


@pytest.mark.parametrize("build_code,live_code", [(7, 0), (0, 124), (0, 0)])
def test_loopback_worker_is_owned_and_environment_restored(monkeypatch, tmp_path, build_code, live_code):
    from scripts.ci import check

    calls = []
    monkeypatch.setattr(check.tempfile, "tempdir", str(tmp_path.resolve()))
    monkeypatch.setattr(check, "ROOT", tmp_path)
    monkeypatch.setattr(sys, "argv", ["check.py", "connector-loopback"])
    monkeypatch.setenv("NBSR_CONNECTOR_GO_TEST", "prior-worker")

    def run(name, argv, cwd, seconds):
        calls.append((name, argv, seconds))
        if name == "connector-loopback-build":
            return {"exit_code": 0}
        if name == "connector-worker-build":
            worker = Path(argv[argv.index("-o") + 1])
            worker.write_text("synthetic worker")
            return {"exit_code": build_code}
        assert Path(os.environ["NBSR_CONNECTOR_GO_TEST"]).exists()
        assert "--exact" in argv and "--ignored" in argv
        return {"exit_code": live_code}

    monkeypatch.setattr(check, "run_command", run)
    assert check.main() == int(bool(build_code or live_code))
    assert len(calls) == (2 if build_code else 3 if live_code else 5)
    assert os.environ["NBSR_CONNECTOR_GO_TEST"] == "prior-worker"
    worker = Path(calls[1][1][calls[1][1].index("-o") + 1])
    assert not worker.parent.exists()
    assert all(c[2] == 90 for c in calls)


def test_default_rust_executes_connector_dispatch_regressions():
    commands = {c.name: c.argv for c in command_groups("rust")}
    cases = {
        "rust-dispatch-boundary": ("--bin", "wp8_interop_server", "connector_refusal_tests::connector_unavailable_refuses_actual_dispatch_before_supervisor"),
        "rust-direct-boundary": ("--bin", "wp8_interop_server", "connector_refusal_tests::direct_demo_keeps_request_validation_before_supervisor"),
        "rust-wrapper-refusal": ("--test", "demo_backend", "connector_mode_refuses_through_private_route_wrapper_before_supervisor"),
        "rust-wrapper-direct": ("--test", "demo_backend", "main_connector_function_relays_positive_federated_credit"),
    }
    for name, (kind, target, case) in cases.items():
        assert name in commands, name
        argv = commands[name]
        assert argv[argv.index(kind) + 1] == target
        assert argv[-4:] == (case, "--", "--exact", "--test-threads=1")
        assert "--no-run" not in argv and "--ignored" not in argv
        assert "--locked" in argv and "--offline" in argv


def test_rust_matrix_prepares_pinned_go_for_direct_regression():
    workflow = json.loads(Path(".github/workflows/ci.yml").read_text())
    job = workflow["jobs"]["rust"]
    assert set(job["strategy"]["matrix"]["os"]) == {"ubuntu-24.04", "windows-2025"}
    steps = job["steps"]
    setup = next((s for s in steps if s.get("uses", "").startswith("actions/setup-go@")), None)
    assert setup is not None
    assert setup["with"]["go-version"] == "1.26.5" and "if" not in setup
    prep = next(s for s in steps if s.get("name") == "Prepare pinned demo backend dependencies")
    assert prep["working-directory"] == "client/nbsr-go-client/demo" and "if" not in prep
    assert "go mod download" in prep["run"] and "go mod verify" in prep["run"]
    run = next(s for s in steps if s.get("name") == "Run bounded Rust profile")
    assert steps.index(setup) < steps.index(prep) < steps.index(run)
    assert run["env"]["GOPROXY"] == "off"
    assert run["env"]["GOFLAGS"] == "-mod=readonly -p=2"
    validate_workflow(workflow)


def test_reader_lifecycle_contracts_run_in_core_ci_on_both_platforms():
    selected = [cmd for cmd in command_groups("python-core") if cmd.name == "reader-lifecycle"]
    assert len(selected) == 1
    assert selected[0].argv[-13:] == (
        "tests/performance/test_reader_settlement.py",
        "tests/performance/test_reader_acquisition.py",
        "tests/performance/test_reader_binding.py",
        "tests/performance/test_reader_windows_owner.py",
        "tests/performance/test_reader_reservations.py",
        "tests/performance/test_reader_capture_adapter.py",
        "tests/performance/test_reader_receipts.py",
        "tests/performance/test_reader_barrier.py",
        "tests/performance/test_reader_pipeline.py",
        "tests/performance/test_reader_watchdog_handoff.py",
        "tests/performance/test_reader_viewer_binding.py",
        "tests/performance/test_viewer_owner_observation.py",
        "tests/performance/test_receiver_observed_owner.py",
    )


def test_connector_docker_supervisor_selected_without_docker_execution():
    command = next(c for c in command_groups("go") if c.name == "connector-docker-supervisor")
    assert command.argv[1:] == (
        "-B", "-m", "unittest", "discover", "-s", "interop/nbsr-go-peer/connector",
        "-p", "test_docker_trial.py",
    )
    result = subprocess.run(command.argv, cwd=Path(__file__).resolve().parents[2],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Ran 8 tests" in result.stderr


def test_connector_currentness_vectors_selected_without_runtime():
    command = next(c for c in command_groups("python-protocol") if c.name == "connector-currentness-vectors")
    assert command.argv[1:] == ("-m", "scripts.verify_connector_currentness_vectors", "--check")
    result = subprocess.run(command.argv, cwd=Path(__file__).resolve().parents[2],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "9 positive, 99 negative; OFFLINE VECTORS ONLY" in result.stdout


def test_connector_source_coverage_vectors_selected_without_runtime():
    command = next(c for c in command_groups("python-protocol") if c.name == "connector-source-coverage-vectors")
    assert command.argv[1:] == ("-m", "scripts.verify_connector_source_coverage_vectors", "--check")
    result = subprocess.run(command.argv, cwd=Path(__file__).resolve().parents[2],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "8 positive, 84 negative; OFFLINE SUPPLIED ORACLES ONLY" in result.stdout
    collection = next(c for c in command_groups("python-protocol") if c.name == "python-protocol")
    assert "tests/protocol" in collection.argv


def test_acp_provider_contract_vectors_selected_offline():
    command = next(c for c in command_groups("python-protocol") if c.name == "acp-provider-contract-vectors")
    assert command.argv[1:] == ("-m", "scripts.verify_acp_provider_contract_vectors", "--check")
    result = subprocess.run(command.argv, cwd=Path(__file__).resolve().parents[2],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "6 positive, 22 negative; OFFLINE PROVIDER CONTRACT ONLY" in result.stdout
    assert "tests/protocol" in next(c for c in command_groups("python-protocol") if c.name == "python-protocol").argv


def test_local_registration_work_bridge_is_explicitly_selected():
    for kind in ("test", "vet"):
        command = next(c for c in command_groups("go") if c.name == f"go-registration-work-{kind}")
        assert command.cwd == "client/nbsr-go-client"
        assert command.argv[command.argv.index("-tags") + 1] == "connector_development"
        assert command.argv[-2:] == ("./internal/session", "./streamclient")
        assert "-mod=readonly" in command.argv
        assert not any("vm" in arg or "benchmark" in arg for arg in command.argv)


def test_stage4_composition_reuses_manual_loopback_worker():
    commands = command_groups("connector-loopback")
    by_name = {c.name: c for c in commands}
    live = by_name["connector-registered-p2d"]
    assert live.argv[-5:] == ("native_go_rust_registered_p2d_reconnect", "--", "--ignored", "--exact", "--nocapture")
    assert "crates/nbsr-connector-stage3/Cargo.toml" in live.argv
    assert "benchmark-harness" not in live.argv
    assert commands.index(by_name["connector-worker-build"]) < commands.index(live)
    rust = {c.name: c for c in command_groups("rust")}
    assert "connector_gateway_admission" in rust["rust-connector-admission"].argv
    assert "connector_p2d_transport" in rust["rust-connector-admission"].argv
    assert "--include-ignored" not in rust["rust-connector-admission"].argv


def test_manual_composition_fetches_and_preserves_isolated_lock():
    workflow = json.loads(Path(".github/workflows/extended.yml").read_text())
    steps = workflow["jobs"]["extended"]["steps"]
    fetch = next(s for s in steps if s.get("name") == "Fetch locked dependencies")["run"]
    assert "connector-loopback" in fetch
    assert "cargo fetch --locked --manifest-path crates/nbsr-connector-stage3/Cargo.toml" in fetch
    check = next(s for s in steps if s.get("name") == "Verify lockfile is unchanged")["run"]
    assert "crates/nbsr-connector-stage3/Cargo.lock" in check


def test_stage4_negative_wire_cases_selected():
    commands = {c.name: c for c in command_groups("connector-loopback")}
    assert commands["connector-registered-p2d-negatives"].argv[-5:] == (
        "native_go_rust_registered_p2d_negatives", "--", "--ignored", "--exact", "--nocapture")


def test_connector_push_uses_only_bounded_loopback_profile():
    workflow = json.loads(Path(".github/workflows/extended.yml").read_text())
    assert workflow["on"]["push"]["branches"] == ["codex/nbsr-v3-wp0-wp1"]
    job = workflow["jobs"]["extended"]
    assert job["env"]["PROFILE"] == "${{ inputs.suite || 'connector-loopback' }}"
    run = next(s for s in job["steps"] if s.get("name") == "Run bounded Rust profile")["run"]
    assert "--timeout 90" in run
    validate_workflow(workflow)


def test_connector_explicit_bind_profile_is_separate_from_benchmark():
    commands = {c.name: c for c in command_groups("rust")}
    command = commands["rust-connector-connect"]
    assert command.argv[command.argv.index("--features") + 1] == "connector-conformance"
    assert command.argv[-4:] == ("--test", "connector_connect", "--", "--test-threads=1")
    assert "benchmark-harness" not in command.argv


def test_protected_desktop_ci_selects_native_worker_and_authority_restarts():
    commands = {cmd.name: cmd for cmd in command_groups("go")}
    authority = commands["go-desktop-anchored-authority-test"]
    assert authority.cwd == "client/nbsr-go-client"
    assert "-modfile=roadmap-join.mod" in authority.argv
    assert "-run=^Test(DesktopPolicyStore|DurableDesktopAuthority|DesktopLabSoftwareIdentity|DesktopSystemdCredential|DesktopLinuxEnrollment|DesktopLabProtectedKey)" in authority.argv
    worker = commands["go-desktop-private-worker-test"]
    assert worker.argv[1:] == ("-B", "scripts/ci/check_desktop_control.py")
    python = next(cmd for cmd in command_groups("python-core") if cmd.name == "python-core")
    assert "scripts/lab/test_desktop_control.py" in python.argv


def test_rust_push_ci_selects_authorization_and_sibling_isolation():
    commands = command_groups("rust")
    targets = {target for command in commands for index, target in enumerate(command.argv) if index and command.argv[index - 1] == "--test" and "--ignored" not in command.argv}
    assert {"admission", "channel_lifecycle", "channel_binding", "route_context", "multi_channel", "multi_stream", "datagram", "stream_gate", "federation", "core_v02_vectors", "stream_credit_vectors", "exporter_vectors", "application_stream", "control"} <= targets


def test_push_ci_selects_offline_operator_enrollment_and_signed_dns():
    core = next(cmd for cmd in command_groups("python-core") if cmd.name == "python-core")
    assert "tests/test_operator_live_enrollment.py" in core.argv
    assert "tests/test_stage11_dns.py" in core.argv
    assert "tests/test_operator_cli_integration.py" not in core.argv


def test_push_ci_selects_windows_agent_ownership_controls_without_fixed_port():
    core = next(cmd for cmd in command_groups("python-core") if cmd.name == "python-core")
    selected = {arg for arg in core.argv if arg.startswith("tests/test_windows_agent.py::")}
    assert len(selected) == 11
    assert "tests/test_windows_agent.py" not in core.argv
    assert "tests/test_windows_agent.py::test_opt_in_adapter_never_removes_an_existing_or_unavailable_address" in selected
    assert "tests/test_windows_agent.py::test_recovery_never_executes_invalid_or_out_of_range_journal_entries" in selected


def test_multi_client_lab_ci_selects_only_synthetic_backend():
    commands = {cmd.name: cmd for cmd in command_groups('go')}
    command = commands['go-multi-client-desktop-lab-test']
    assert command.cwd == 'interop/nbsr-go-peer'
    assert command.argv == (
        'go', 'test', '-mod=readonly', '-p=2', '-count=1', '-parallel=1',
        '-tags=connector_development,stage6_quic,stage11_quic,roadmap_join,roadmap_fixture,nbsr_live_enrollment_lab',
        '-run=^TestSplitMulti', '-timeout=90s', './wirepeer',
    )


def test_multi_desktop_https_ci_requires_native_binary():
    commands={cmd.name:cmd for cmd in command_groups('go')}
    command=commands['go-multi-client-https-lab-test']
    assert command.argv[1:] == ('-B','scripts/ci/check_multi_pairing.py')

def test_multi_desktop_ci_rejects_omitted_renewal_scenario():
    from scripts.ci.check_multi_pairing import native_suite_passed
    old = "test_shared_gateway_two_independent_https_clients ... ok\nRan 1 test\nOK"
    both = ("test_shared_gateway_two_independent_https_clients ... ok\n"
            "test_renewable_controller_check_open_hold ... ok\nRan 2 tests\nOK")
    assert not native_suite_passed(0, old)
    assert native_suite_passed(0, both)
    assert not native_suite_passed(1, both)
    assert not native_suite_passed(0, both.replace("... ok", "... skipped", 1))
    assert not native_suite_passed(0, both.replace("test_renewable_controller_check_open_hold", "test_other"))


def test_commissioned_gateway_process_ci_linux_only(monkeypatch):
    name = "go-acp-commissioned-gateway-process-test"
    for platform in ("linux", "win32"):
        with monkeypatch.context() as patch:
            patch.setattr(sys, "platform", platform)
            matches = [c for c in command_groups("go") if c.name == name]
            if platform == "linux":
                assert len(matches) == 1
                assert matches[0].cwd == "client/nbsr-go-client"
                assert matches[0].argv == (
                    "go", "test", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2", "-count=1",
                    "-timeout=100s", "-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab",
                    "-run=^TestCommissioned(GatewaySourceProcess|SourceBinaryBootstrap|LiveSourceBootstrap|GatewayIPCClient|GatewayBinaryBootstrap|PairFrames|ActiveAdminSignature|PreEnrollment(RealMTLS|OperatorProof|Bounds)|Launcher(WorkerPins|RejectsStaleAndWrongRoles))$", "./internal/authority", "./cmd/nbsr-commissioned-source-lab", "./cmd/nbsr-commissioned-gateway-lab", "./cmd/nbsr-commissioned-pair-lab",
                )
            else:
                assert not matches

def test_commercial_distribution_gate_regressions_are_selected():
    core = command_groups("python-core")[0].argv
    assert core.count("tests/test_release_packaging.py") == 1
    assert core.count("tests/test_commercial_zip_gate.py") == 1
