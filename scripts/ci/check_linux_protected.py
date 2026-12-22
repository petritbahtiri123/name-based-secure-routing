"""Hosted modern Linux synthetic protected-credential gate; never treat a skip as PASS."""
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
    'TestRoadmapDesktopEnrollmentControllerVerifiesCertificateAtResponseTime',
)
WORKER_TESTS = ('TestDesktopPrivateProtectedWorkerRestart',)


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


def run_tests(cwd, flags, package, names, seconds, env):
    selection = '^(' + '|'.join(names) + ')$'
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
        return 0 if run_tests(CLIENT / 'demo', ['-tags=roadmap_fixture'], './cmd/nbsr-demo-client',
                              WORKER_TESTS, 320, env) else 1


if __name__ == '__main__':
    raise SystemExit(main())
