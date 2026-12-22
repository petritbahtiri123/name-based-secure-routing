import json
from pathlib import Path

import pytest

from scripts.ci.check import validate_workflow


def test_protected_linux_workflow_requires_native_provider_and_worker():
    path = Path('.github/workflows/linux-protected-desktop.yml')
    assert path.is_file(), 'missing modern Linux native CI lane'
    workflow = json.loads(path.read_text(encoding='utf-8'))
    validate_workflow(workflow)
    job = workflow['jobs']['linux-protected-desktop']
    assert job['runs-on'] == 'ubuntu-26.04'
    assert 'push' in workflow['on'] and 'pull_request' in workflow['on']
    assert any(s.get('run') == 'python -B scripts/ci/check_linux_protected.py' for s in job['steps'])
    from scripts.ci.check_linux_protected import AUTHORITY_TESTS, WORKER_TESTS
    assert 'TestDesktopSystemdCredentialNativeSynthetic' in AUTHORITY_TESTS
    assert 'TestRoadmapDesktopEnrollmentControllerVerifiesCertificateAtResponseTime' in AUTHORITY_TESTS
    assert WORKER_TESTS == ('TestDesktopPrivateProtectedWorkerRestart',)


@pytest.mark.parametrize('actions,expected', [
    (['run', 'pass'], True), (['run', 'skip'], False),
    (['run', 'fail'], False), ([], False), (['pass'], False),
])
def test_go_native_evidence_rejects_skipped_missing_or_failed_test(actions, expected):
    from scripts.ci.check_linux_protected import tests_completed
    events = [json.dumps({'Action': a, 'Test': 'TestNative'}) for a in actions]
    assert tests_completed('\n'.join(events), ('TestNative',)) is expected
