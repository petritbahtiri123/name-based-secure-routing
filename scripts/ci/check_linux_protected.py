"""Hosted modern Linux synthetic protected-credential gate; never treat a skip as PASS."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CLIENT = ROOT / 'client/nbsr-go-client'
NATIVE = 'TestDesktopSystemdCredentialNativeSynthetic'
AUTHORITY_TESTS = (
    NATIVE,
    'TestDesktopSystemdCredentialCommandContract',
    'TestDesktopSystemdCredentialOutputBound',
    'TestDesktopSystemdCredentialCopyBound',
    'TestDesktopLinuxEnrollmentRootAndLock',
    'TestDesktopLinuxEnrollmentAtomicLifecycle',
    'TestDesktopLinuxEnrollmentRejectsUnsafeFiles',
    'TestDesktopLabSoftwareIdentityExplicitLifecycle',
    'TestDesktopLabSoftwareIdentityLinuxPurposeSeparation',
    'TestDesktopLabProtectedKeyLinuxRoles',
    'TestDesktopLabProtectedKeyLinuxFailureClosed',
    'TestDesktopRetentionAnchorProtectedProcess',
    'TestRoadmapDesktopEnrollmentControllerVerifiesCertificateAtResponseTime',
)
WORKER_TESTS = ('TestDesktopPrivateProtectedWorkerRestart',)
INDEPENDENT_TESTS = ('TestRetentionIndependentProtectedProcess',)


def test_results(output, names):
    observed = {name: [] for name in names}
    for line in output.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            return dict.fromkeys(names, 'INVALID EVIDENCE')
        if type(event) is not dict:
            return dict.fromkeys(names, 'INVALID EVIDENCE')
        name = event.get('Test')
        action = event.get('Action')
        if name in observed and action in ('run', 'pass', 'skip', 'fail'):
            observed[name].append(action)
    status = {('run', 'pass'): 'PASS', ('run', 'fail'): 'FAIL',
              ('run', 'skip'): 'SKIP', (): 'NOT RUN', ('run',): 'INCOMPLETE'}
    return {name: status.get(tuple(actions), 'INVALID EVIDENCE') for name, actions in observed.items()}


def tests_completed(output, names):
    return all(result == 'PASS' for result in test_results(output, names).values())


def run_tests(cwd, flags, package, names, seconds, env, selection=None):
    selection = selection or '^(' + '|'.join(names) + ')$'
    completed = subprocess.run(
        ['go', 'test', '-json', '-mod=readonly', '-p=2', '-parallel=1', '-count=1',
         f'-timeout={seconds}s', *flags, '-run', selection, package],
        cwd=cwd, env=env, capture_output=True, text=True, timeout=seconds + 60, check=False,
    )
    results = test_results(completed.stdout, names)
    for name, result in results.items():
        print(f'{result}: {name}', flush=True)
    print(f'Go test exit code: {completed.returncode}', flush=True)
    return completed.returncode == 0 and all(result == 'PASS' for result in results.values())


def commissioned_ci_source_pin(env):
    # The hosted checkout is clean. Hash the committed input-tree inventory,
    # not a writable build directory or an inferred worker identity.
    scopes = ['client/nbsr-go-client', 'interop/nbsr-go-peer', 'vectors', 'crates', 'scripts/lab', 'LICENSE']
    def git(*args):
        result = subprocess.run(['git', *args], cwd=ROOT, env=env, capture_output=True,
                                timeout=15, check=False)
        if result.returncode:
            raise ValueError('candidate Git provenance unavailable')
        return result.stdout
    base = git('rev-parse', 'HEAD').decode('ascii').strip()
    if not re.fullmatch(r'[0-9a-f]{40}', base):
        raise ValueError('invalid candidate base')
    if git('status', '--porcelain', '--untracked-files=all', '--', *scopes):
        raise ValueError('commissioned CI source tree is not clean')
    tree = git('ls-tree', '-r', '-z', 'HEAD', '--', *scopes)
    if not tree:
        raise ValueError('empty candidate tree inventory')
    return base, hashlib.sha256(tree).hexdigest()


def run_independent_process(directory, flags, env):
    private = (Path(directory) / 'independent-worker').resolve()
    private.mkdir(mode=0o700)
    binary = private / 'nbsr-commissioned-independent-lab'
    completed = subprocess.run(['go', 'build', '-mod=readonly', '-p=2', *flags,
                                '-o', str(binary), './cmd/nbsr-commissioned-independent-lab'],
                               cwd=CLIENT, env=env, capture_output=True, text=True,
                               timeout=120, check=False)
    if completed.returncode or not binary.is_file():
        print('FAIL: independent retention role build', flush=True)
        return False
    binary.chmod(0o700)
    with binary.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    role_env = env.copy()
    role_env.update(NBSR_RETENTION_INDEPENDENT_BINARY_TEST=str(binary),
                    NBSR_RETENTION_INDEPENDENT_BINARY_SHA256=digest)
    if not run_tests(CLIENT, flags, './internal/authority',
                     ('TestRetentionIndependentBinaryProcess', 'TestRetentionIndependentSourceKeysAndPipe', 'TestRetentionPairHolderProcess'), 180, role_env,
                     selection='^TestRetention(IndependentBinaryProcess|IndependentSourceKeysAndPipe|PairHolderProcess)$'):
        return False
    env.update(NBSR_RETENTION_INDEPENDENT_BINARY_TEST=str(binary),
               NBSR_RETENTION_INDEPENDENT_BINARY_SHA256=digest)
    return True


def run_commissioned_process_pair(directory, env):
    # Two independently built protected roles; exact binaries are pinned
    # before the real source/QUIC acceptance runs. No fixture fallback.
    flags = ['-modfile=roadmap-join.mod',
             '-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic,nbsr_live_enrollment_lab']
    # Direct script invocation does not guarantee that the repo root is on sys.path.
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from scripts.lab.package_desktop_lab import (
        build_package, verify_commissioned_source_package, verify_commissioned_gateway_package, verify_commissioned_pair_package,
        verify_commissioned_live_source_package, verify_commissioned_live_pair_package, prepare_commissioned_pair_install,
        prepare_held_client_install,
    )
    try:
        base, snapshot = commissioned_ci_source_pin(env)
    except (ValueError, OSError, subprocess.SubprocessError):
        print('BLOCKED: commissioned CI source provenance', flush=True)
        return False
    pair_env, live_env, held_env = env.copy(), env.copy(), env.copy()
    held_specs = {}
    verifiers = {
        'source': verify_commissioned_source_package,
        'gateway': verify_commissioned_gateway_package,
        'pair': verify_commissioned_pair_package,
        'live-source': verify_commissioned_live_source_package,
        'live-pair': verify_commissioned_live_pair_package,
    }

    def held_spec(binary, digest, package_role):
        archive = (Path(directory) / f'commissioned-{package_role}-lab.zip').resolve()
        if package_role != 'gateway':
            build_package('linux-amd64', binary, digest, archive, role=f'commissioned-{package_role}',
                          base_commit=base, source_snapshot_sha256=snapshot)
        with archive.open('rb') as stream:
            archive_pin = hashlib.file_digest(stream, 'sha256').hexdigest()
        return archive, archive_pin, digest, base, snapshot

    def package_role(binary, digest, package_role):
        archive = (Path(directory) / f'commissioned-{package_role}-lab.zip').resolve()
        install = (Path(directory) / f'installed-{package_role}').resolve()
        build_package('linux-amd64', binary, digest, archive, role=f'commissioned-{package_role}',
                      base_commit=base, source_snapshot_sha256=snapshot)
        with archive.open('rb') as stream:
            archive_pin = hashlib.file_digest(stream, 'sha256').hexdigest()
        verified = verifiers[package_role](archive, archive_pin, digest, base, snapshot)
        install.mkdir(mode=0o700)
        worker = install / binary.name
        fd = os.open(worker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o700)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(verified)
        with worker.open('rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != digest:
                raise ValueError('extracted worker pin mismatch')
        print(f'PASS: commissioned {package_role} archive {archive_pin} worker {digest}', flush=True)
        return str(worker)

    for role in ('source', 'gateway', 'pair'):
        binary = (Path(directory) / f'nbsr-commissioned-{role}-lab').resolve()
        command = ['go', 'build', '-mod=readonly', '-p=2', *flags,
                   '-o', str(binary), f'./cmd/nbsr-commissioned-{role}-lab']
        completed = subprocess.run(command, cwd=CLIENT, env=env, capture_output=True,
                                   text=True, timeout=120, check=False)
        if completed.returncode or not binary.is_file():
            print(f'FAIL: commissioned {role} build', flush=True)
            return False
        with binary.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        try:
            static_worker = package_role(binary, digest, role)
            live_worker = package_role(binary, digest, 'live-' + role) if role != 'gateway' else static_worker
            held_specs[role] = held_spec(binary, digest, 'held-' + role if role != 'gateway' else role)
        except (OSError, ValueError):
            print(f'FAIL: commissioned {role} package verification', flush=True)
            return False
        for target, worker in ((pair_env, static_worker), (live_env, live_worker)):
            target[f'NBSR_COMMISSIONED_{role.upper()}_BINARY_TEST'] = worker
            target[f'NBSR_COMMISSIONED_{role.upper()}_BINARY_SHA256'] = digest
        if role == 'source':
            live_env['NBSR_COMMISSIONED_LIVE_SOURCE_BINARY_TEST'] = live_worker
            live_env['NBSR_COMMISSIONED_LIVE_SOURCE_BINARY_SHA256'] = digest
    independent = env.get('NBSR_RETENTION_INDEPENDENT_BINARY_TEST')
    independent_pin = env.get('NBSR_RETENTION_INDEPENDENT_BINARY_SHA256')
    if not independent or not independent_pin:
        print('FAIL: independent retention role provenance unavailable', flush=True)
        return False
    try:
        held_specs['independent'] = held_spec(Path(independent), independent_pin, 'independent')
        private = (Path(directory) / 'held-install').resolve()
        private.mkdir(mode=0o700)
        paths = prepare_commissioned_pair_install(private, held_specs, live=True, held=True)
        for role in ('source', 'gateway', 'pair'):
            held_env[f'NBSR_COMMISSIONED_{role.upper()}_BINARY_TEST'] = str(paths[role])
            held_env[f'NBSR_COMMISSIONED_{role.upper()}_BINARY_SHA256'] = held_specs[role][2]
        held_env.update(NBSR_RETENTION_INDEPENDENT_BINARY_TEST=str(paths['independent']),
                        NBSR_RETENTION_INDEPENDENT_BINARY_SHA256=independent_pin)
        print('PASS: held source, gateway, supervisor and independent worker verified before extraction', flush=True)
    except (OSError, ValueError):
        print('FAIL: held four-role package verification', flush=True)
        return False
    binary = (Path(directory) / 'nbsr-commissioned-client-lab').resolve()
    completed = subprocess.run(['go', 'build', '-mod=readonly', '-p=2', *flags, '-o', str(binary),
                                './cmd/nbsr-commissioned-client-lab'],
                               cwd=CLIENT, env=env, capture_output=True, text=True, timeout=120, check=False)
    if completed.returncode or not binary.is_file():
        print('FAIL: held desktop client build', flush=True)
        return False
    try:
        with binary.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        archive = (Path(directory) / 'held-client-lab.zip').resolve()
        build_package('linux-amd64', binary, digest, archive, role='held-client',
                      base_commit=base, source_snapshot_sha256=snapshot)
        with archive.open('rb') as stream:
            archive_pin = hashlib.file_digest(stream, 'sha256').hexdigest()
        worker = prepare_held_client_install(
            (Path(directory) / 'installed-held-client').resolve(),
            (archive, archive_pin, digest, base, snapshot, 'linux-amd64'))
        held_env.update(NBSR_COMMISSIONED_CLIENT_BINARY_TEST=str(worker),
                        NBSR_COMMISSIONED_CLIENT_BINARY_SHA256=digest,
                        NBSR_COMMISSIONED_LIVE_SOURCE_BINARY_TEST=str(paths['source']),
                        NBSR_COMMISSIONED_LIVE_SOURCE_BINARY_SHA256=held_specs['source'][2])
        print(f'PASS: held client archive {archive_pin} worker {digest}', flush=True)
    except (OSError, ValueError):
        print('FAIL: held client package verification', flush=True)
        return False
    cases = (('TestCommissionedGatewaySourceProcess', 'first'),
             ('TestCommissionedGatewaySourceProcess', 'second'),
             ('TestCommissionedLauncherFaults', 'partial-gateway'),
             ('TestCommissionedLauncherFaults', 'source-death'),
             ('TestCommissionedExternalLauncherFaults', 'external-partial'),
             ('TestCommissionedExternalLauncherFaults', 'external-source-death'),
             ('TestCommissionedExternalLauncherFaults', 'external-eof'))
    for name, side in cases:
        if not run_tests(CLIENT, flags, './internal/authority', (name, f'{name}/{side}'),
                         85, pair_env, selection=f'^{name}$/^{side}$'):
            return False
    if not run_tests(CLIENT, flags, './internal/authority', ('TestCommissionedLiveSourceProcess',),
                     95, live_env, selection='^TestCommissionedLiveSourceProcess$'):
        return False
    if not live_env.get('NBSR_RETENTION_INDEPENDENT_BINARY_TEST') or not live_env.get('NBSR_RETENTION_INDEPENDENT_BINARY_SHA256'):
        print('FAIL: independent retention role provenance unavailable', flush=True)
        return False
    if not run_tests(CLIENT, flags, './internal/authority', ('TestCommissionedIndependentLiveSourceProcess',),
                     120, live_env, selection='^TestCommissionedIndependentLiveSourceProcess$'):
        return False
    for side in ('first', 'second'):
        name = 'TestCommissionedLiveGatewaySourceProcess'
        if not run_tests(CLIENT, flags, './internal/authority', (name, f'{name}/{side}'),
                         120, live_env, selection=f'^{name}$/^{side}$'):
            return False
    for side in ('first', 'second'):
        name = 'TestCommissionedIndependentLiveGatewaySourceProcess'
        if not run_tests(CLIENT, flags, './internal/authority', (name, f'{name}/{side}'),
                         120, live_env, selection=f'^{name}$/^{side}$'):
            return False
    if not run_tests(CLIENT, flags, './internal/authority', ('TestCommissionedIndependentLiveGatewayFault',),
                     120, live_env, selection='^TestCommissionedIndependentLiveGatewayFault$'):
        return False
    if not run_tests(CLIENT, flags, './internal/authority', ('TestCommissionedHeldLiveGatewaySourceProcess',),
                     120, held_env, selection='^TestCommissionedHeldLiveGatewaySourceProcess$'):
        return False
    if not run_tests(CLIENT, flags, './internal/authority', ('TestCommissionedColdSourceRecovery',),
                     180, held_env, selection='^TestCommissionedColdSourceRecovery$'):
        return False
    if not run_tests(CLIENT, flags, './internal/authority', ('TestHeldClientRealEnrollmentProcess',),
                     150, held_env, selection='^TestHeldClientRealEnrollmentProcess$'):
        return False
    # The public Python adapter runs the same real application scenario in
    # both directions, plus the bounded public lane. Keep the direct test
    # available for focused diagnosis without duplicating long CI workloads.
    public_root = Path(held_env['NBSR_COMMISSIONED_CLIENT_BINARY_TEST']).parent
    try:
        frontend_pins = json.loads((public_root/'manifest.json').read_text(encoding='utf-8'))['files']
        frontend, pairing = (frontend_pins[name] for name in ('held_desktop_control.py', 'pairing_https.py'))
        for name, digest in (('held_desktop_control.py', frontend), ('pairing_https.py', pairing)):
            if (not re.fullmatch(r'[0-9a-f]{64}', digest)
                    or hashlib.sha256((public_root/name).read_bytes()).hexdigest() != digest):
                raise ValueError('public frontend pin mismatch')
    except (OSError, ValueError, KeyError, TypeError):
        print('FAIL: verified public frontend provenance unavailable', flush=True)
        return False
    public_env = dict(held_env, NBSR_HELD_PUBLIC_PYTHON_DIR=str(public_root),
                      NBSR_HELD_PUBLIC_FRONTEND_SHA256=frontend, NBSR_HELD_PUBLIC_PAIRING_SHA256=pairing)
    for side in ('first', 'second'):
        name = 'TestHeldClientPublicPythonApplicationProcess'
        if not run_tests(CLIENT, flags, './internal/authority', (name, f'{name}/{side}'),
                         165, public_env, selection=f'^{name}$/^{side}$'):
            return False
    return run_tests(CLIENT, flags, './internal/authority',
                     ('TestCommissionedPreEnrollmentRealMTLS', 'TestCommissionedPreEnrollmentOperatorProof',
                      'TestCommissionedPreEnrollmentBounds'), 90, live_env,
                     selection='^TestCommissionedPreEnrollment(RealMTLS|OperatorProof|Bounds)$')


def main():
    if sys.platform != 'linux' or os.geteuid() == 0 or os.environ.get('GITHUB_ACTIONS') != 'true':
        print('BLOCKED: hosted non-root Linux runner required')
        return 1
    version = subprocess.run(['/usr/bin/systemd-creds', '--version'], capture_output=True, text=True,
                             timeout=10, check=False)
    match = re.match(r'systemd\s+(\d+)', version.stdout)
    if version.returncode or not match or int(match[1]) < 256:
        print('BLOCKED: systemd-creds >=256 required')
        return 1
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith('NBSR_')}
    env.update(GOENV='off', GOTELEMETRY='off', GOWORK='off', GOTOOLCHAIN='local',
               GOMAXPROCS='2', GOPROXY='off', GOSUMDB='off', NBSR_TEST_SYSTEMD_CREDENTIAL='1')
    authority_flags = ['-modfile=roadmap-join.mod',
                       '-tags=roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic']
    with tempfile.TemporaryDirectory(prefix='nbsr-linux-protected-') as directory:
        env['TMPDIR'] = str(Path(directory).resolve(strict=True))
        if not run_tests(CLIENT, authority_flags, './internal/authority', (NATIVE,), 90, env):
            return 1
        if not run_tests(CLIENT, authority_flags, './internal/authority', AUTHORITY_TESTS[1:], 240, env):
            return 1
        independent_flags = [authority_flags[0], authority_flags[1] + ',nbsr_live_enrollment_lab']
        if not run_tests(CLIENT, independent_flags, './internal/authority', INDEPENDENT_TESTS, 120, env):
            return 1
        if not run_tests(CLIENT, independent_flags, './cmd/nbsr-commissioned-client-lab',
                         ('TestHeldAppInheritedPipeDeadline', 'TestHeldAppRawBlockingDescriptorIsNotDeadlineCapable'),
                         45, env, selection='^TestHeldApp(InheritedPipeDeadline|RawBlockingDescriptorIsNotDeadlineCapable)$'):
            return 1
        if not run_tests(CLIENT, independent_flags, './internal/authority',
                         ('TestHeldClientAdmissionPrivatePipes', 'TestHeldClientAdmissionRejectsWrongAck',
                          'TestHeldClientAppControlFrames'),
                         45, env, selection='^TestHeldClient(AdmissionPrivatePipes|AdmissionRejectsWrongAck|AppControlFrames)$'):
            return 1
        supervisor = 'TestHeldSupervisorAdmissionOneUse'
        supervisor_cases = (supervisor, *(f'{supervisor}/{case}' for case in
                             ('valid', 'wrong_owner', 'wrong_proof', 'gateway_rejects', 'malformed')))
        if not run_tests(CLIENT, independent_flags, './internal/authority',
                         supervisor_cases, 45, env, selection=f'^{supervisor}$'):
            return 1
        launch = 'TestHeldSupervisorLaunchRejectsUnpinnedOrCancelled'
        if not run_tests(CLIENT, independent_flags, './internal/authority',
                         (launch,), 45, env, selection=f'^{launch}$'):
            return 1
        reply = 'TestHeldSupervisorOpenReplyIsPublic'
        if not run_tests(CLIENT, independent_flags, './internal/authority',
                         (reply,), 45, env, selection=f'^{reply}$'):
            return 1
        for public in ('TestHeldSupervisorPublicFrameNeverAcceptsRouteOrAdmin',
                       'TestHeldSupervisorPublicObservationsPreserveOriginalStream'):
            if not run_tests(CLIENT, independent_flags, './internal/authority',
                             (public,), 45, env, selection=f'^{public}$'):
                return 1
        lane = 'TestHeldSupervisorPublicLaneNeverReturnsPrivateFields'
        lane_cases = (lane, *(f'{lane}/{case}' for case in ('normal', 'admin', 'private_reply')))
        if not run_tests(CLIENT, independent_flags, './internal/authority',
                         lane_cases, 45, env, selection=f'^{lane}$'):
            return 1
        for frontend in ('TestHeldSupervisorFrontendRejectsUnpinnedOrAliasedPipes',
                         'TestHeldSupervisorFrontendLaunchRequiresPublicOnlyMode',
                         'TestHeldGraphicalButtonsLayout'):
            if not run_tests(CLIENT, independent_flags, './internal/authority',
                             (frontend,), 45, env, selection=f'^{frontend}$'):
                return 1
        if not run_tests(CLIENT, independent_flags, 'nbsr.local/interop/nbsr-go-peer/wirepeer',
                         ('TestHeldApplicationGatewayPins',), 45, env,
                         selection='^TestHeldApplicationGatewayPins$'):
            return 1
        if not run_independent_process(Path(directory), independent_flags, env):
            return 1
        if not run_commissioned_process_pair(Path(directory), env):
            return 1
        return 0 if run_tests(CLIENT / 'demo', ['-tags=roadmap_fixture'], './cmd/nbsr-demo-client',
                              WORKER_TESTS, 320, env) else 1


if __name__ == '__main__':
    raise SystemExit(main())
