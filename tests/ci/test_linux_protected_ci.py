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
    from scripts.ci.check_linux_protected import AUTHORITY_TESTS, WORKER_TESTS, INDEPENDENT_TESTS
    assert 'TestDesktopSystemdCredentialNativeSynthetic' in AUTHORITY_TESTS
    assert 'TestDesktopRetentionAnchorProtectedProcess' in AUTHORITY_TESTS
    assert 'TestRoadmapDesktopEnrollmentControllerVerifiesCertificateAtResponseTime' in AUTHORITY_TESTS
    assert WORKER_TESTS == ('TestDesktopPrivateProtectedWorkerRestart',)
    assert INDEPENDENT_TESTS == ('TestRetentionIndependentProtectedProcess',)


@pytest.mark.parametrize('actions,expected', [
    (['run', 'pass'], True), (['run', 'skip'], False),
    (['run', 'fail'], False), ([], False), (['pass'], False),
])
def test_go_native_evidence_rejects_skipped_missing_or_failed_test(actions, expected):
    from scripts.ci.check_linux_protected import tests_completed
    events = [json.dumps({'Action': a, 'Test': 'TestNative'}) for a in actions]
    assert tests_completed('\n'.join(events), ('TestNative',)) is expected


def test_native_result_reports_individual_failures_and_missing_tests():
    from scripts.ci.check_linux_protected import test_results
    names = ('Passed', 'Failed', 'Skipped', 'Missing', 'Incomplete')
    events = [('Passed', 'run'), ('Passed', 'pass'), ('Failed', 'run'), ('Failed', 'fail'),
              ('Skipped', 'run'), ('Skipped', 'skip'), ('Incomplete', 'run')]
    output = '\n'.join(json.dumps({'Action': action, 'Test': name}) for name, action in events)
    assert test_results(output, names) == {
        'Passed': 'PASS', 'Failed': 'FAIL', 'Skipped': 'SKIP', 'Missing': 'NOT RUN', 'Incomplete': 'INCOMPLETE',
    }
    assert set(test_results(output + '\ninvalid', names).values()) == {'INVALID EVIDENCE'}

def test_commissioned_protected_ci_pins_actual_roles_and_requires_both_directions(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import hashlib
    from scripts.ci import check_linux_protected as ci
    calls=[]
    client_extractions=[]
    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        out=Path(argv[argv.index('-o')+1])
        out.write_bytes(b'\x7fELF\x02\x01'+bytes(12)+b'\x3e\x00'+argv[-1].encode())
        return SimpleNamespace(returncode=0)
    def fake_tests(cwd, flags, package, names, seconds, env, selection=None):
        calls.append((selection, env.copy(), names))
        return True
    monkeypatch.setattr(ci.subprocess,'run',fake_run)
    monkeypatch.setattr(ci,'run_tests',fake_tests)
    monkeypatch.setattr(ci,'commissioned_ci_source_pin',lambda env:('1'*40,'2'*64),raising=False)
    independent=tmp_path/'nbsr-commissioned-independent-lab'
    independent.write_bytes(b'\x7fELF\x02\x01'+bytes(12)+b'\x3e\x00independent')
    pin=hashlib.sha256(independent.read_bytes()).hexdigest()
    from scripts.lab import package_desktop_lab as pkg
    held_extractions=[]
    def fake_held_install(root, specs, *, live, held):
        assert live and held and set(specs)=={'source','gateway','pair','independent'}
        result={}
        for role,spec in specs.items():
            package_role='commissioned-'+('held-' if role in ('source','pair') else '')+role
            raw=pkg._verify_commissioned_package(*spec,package_role)
            folder=root/('installed-'+role)
            folder.mkdir()
            worker=folder/pkg.COMMISSIONED_ROLES[package_role][1]
            worker.write_bytes(raw)
            result[role]=worker
        held_extractions.append(result)
        return result
    monkeypatch.setattr(pkg,'prepare_commissioned_pair_install',fake_held_install)
    def fake_client_install(root, spec):
        raw=pkg.verify_held_client_package(*spec)
        root.mkdir()
        worker=root/'nbsr-commissioned-client-lab'
        for name, contents in raw.items():
            (root/name).write_bytes(contents)
        client_extractions.append(worker)
        return worker
    monkeypatch.setattr(pkg,'prepare_held_client_install',fake_client_install)
    assert ci.run_commissioned_process_pair(tmp_path, {'NBSR_TEST_SYSTEMD_CREDENTIAL':'1','NBSR_RETENTION_INDEPENDENT_BINARY_TEST':str(independent),'NBSR_RETENTION_INDEPENDENT_BINARY_SHA256':pin})
    assert [a[-1] for a, _ in calls[:4]]==['./cmd/nbsr-commissioned-source-lab','./cmd/nbsr-commissioned-gateway-lab','./cmd/nbsr-commissioned-pair-lab','./cmd/nbsr-commissioned-client-lab']
    assert [entry[0] for entry in calls[4:]]==['^TestCommissionedGatewaySourceProcess$/^first$','^TestCommissionedGatewaySourceProcess$/^second$','^TestCommissionedLauncherFaults$/^partial-gateway$','^TestCommissionedLauncherFaults$/^source-death$','^TestCommissionedExternalLauncherFaults$/^external-partial$','^TestCommissionedExternalLauncherFaults$/^external-source-death$','^TestCommissionedExternalLauncherFaults$/^external-eof$','^TestCommissionedLiveSourceProcess$','^TestCommissionedIndependentLiveSourceProcess$','^TestCommissionedLiveGatewaySourceProcess$/^first$','^TestCommissionedLiveGatewaySourceProcess$/^second$','^TestCommissionedIndependentLiveGatewaySourceProcess$/^first$','^TestCommissionedIndependentLiveGatewaySourceProcess$/^second$','^TestCommissionedIndependentLiveGatewayFault$','^TestCommissionedHeldLiveGatewaySourceProcess$','^TestCommissionedColdSourceRecovery$','^TestHeldClientRealEnrollmentProcess$','^TestHeldClientPublicPythonApplicationProcess$/^first$','^TestHeldClientPublicPythonApplicationProcess$/^second$','^TestCommissionedPreEnrollment(RealMTLS|OperatorProof|Bounds)$']
    assert len(held_extractions)==1 and len(client_extractions)==1
    for selection,env,names in calls[4:]:
        client_mode='HeldClientRealEnrollment' in selection or 'HeldClientPublicPythonApplication' in selection
        held_mode=client_mode or 'CommissionedHeldLive' in selection or 'ColdSourceRecovery' in selection
        live_mode=client_mode or 'LiveSourceProcess' in selection or 'LiveGatewaySourceProcess' in selection or 'LiveGatewayFault' in selection or 'ColdSourceRecovery' in selection or 'PreEnrollment' in selection
        for role in ('SOURCE','GATEWAY','PAIR'):
            path=Path(env[f'NBSR_COMMISSIONED_{role}_BINARY_TEST'])
            package_role=(('held-' if held_mode else 'live-') if live_mode and role!='GATEWAY' else '')+role.lower()
            assert path.is_absolute() and path.parent.name==('installed-'+role.lower() if held_mode else f'installed-{package_role}')
            assert (tmp_path/f'commissioned-{package_role}-lab.zip').is_file()
            assert env[f'NBSR_COMMISSIONED_{role}_BINARY_SHA256']==hashlib.sha256(path.read_bytes()).hexdigest()
        if live_mode and not held_mode:
            live=Path(env['NBSR_COMMISSIONED_LIVE_SOURCE_BINARY_TEST'])
            assert live.is_absolute() and live.parent.name=='installed-live-source' and env['NBSR_COMMISSIONED_LIVE_SOURCE_BINARY_SHA256']==hashlib.sha256(live.read_bytes()).hexdigest()
        if client_mode:
            assert Path(env['NBSR_COMMISSIONED_CLIENT_BINARY_TEST'])==client_extractions[0]
            assert hashlib.sha256(client_extractions[0].read_bytes()).hexdigest()==env['NBSR_COMMISSIONED_CLIENT_BINARY_SHA256']
            assert env['NBSR_COMMISSIONED_LIVE_SOURCE_BINARY_TEST']==str(held_extractions[0]['source'])
            if 'HeldClientPublicPythonApplication' in selection:
                assert env['NBSR_HELD_PUBLIC_PYTHON_DIR']==str(client_extractions[0].parent)
                assert env['NBSR_HELD_PUBLIC_FRONTEND_SHA256']==hashlib.sha256((client_extractions[0].parent/'held_desktop_control.py').read_bytes()).hexdigest()
                assert env['NBSR_HELD_PUBLIC_PAIRING_SHA256']==hashlib.sha256((client_extractions[0].parent/'pairing_https.py').read_bytes()).hexdigest()
        if client_mode or 'CommissionedIndependentLive' in selection or 'CommissionedHeldLive' in selection or 'ColdSourceRecovery' in selection:
            assert env['NBSR_RETENTION_INDEPENDENT_BINARY_TEST']==str(held_extractions[0]['independent'] if held_mode else independent) and env['NBSR_RETENTION_INDEPENDENT_BINARY_SHA256']==pin
        assert (len(names)==2 and names[1].startswith(names[0]+'/')) or names in (('TestCommissionedLiveSourceProcess',),('TestCommissionedIndependentLiveSourceProcess',),('TestCommissionedIndependentLiveGatewayFault',),('TestCommissionedHeldLiveGatewaySourceProcess',),('TestCommissionedColdSourceRecovery',),('TestHeldClientRealEnrollmentProcess',)) or names==('TestCommissionedPreEnrollmentRealMTLS','TestCommissionedPreEnrollmentOperatorProof','TestCommissionedPreEnrollmentBounds')

def test_commissioned_ci_source_pin_requires_clean_inventory(monkeypatch):
    import hashlib
    from types import SimpleNamespace
    from scripts.ci import check_linux_protected as ci
    outputs=iter([(b'1'*40+b'\n',0),(b'',0),(b'100644 blob 123\tclient/nbsr-go-client/go.mod\0',0)])
    def fake(*args, **kwargs):
        raw,rc=next(outputs)
        return SimpleNamespace(stdout=raw,returncode=rc)
    monkeypatch.setattr(ci.subprocess,'run',fake)
    assert ci.commissioned_ci_source_pin({})==('1'*40,hashlib.sha256(b'100644 blob 123\tclient/nbsr-go-client/go.mod\0').hexdigest())
    outputs=iter([(b'1'*40+b'\n',0),(b' M client/nbsr-go-client/go.mod\n',0)])
    with pytest.raises(ValueError):
        ci.commissioned_ci_source_pin({})

def test_independent_worker_ci_pins_exact_binary(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import hashlib
    from scripts.ci import check_linux_protected as ci
    calls = []
    def build(argv, **kwargs):
        out = Path(argv[argv.index('-o')+1])
        out.write_bytes(b'\x7fELF\x02\x01'+bytes(12)+b'\x3e\x00independent')
        calls.append(out)
        return SimpleNamespace(returncode=0)
    def run(cwd, flags, package, names, seconds, env, selection=None):
        assert names == ('TestRetentionIndependentBinaryProcess','TestRetentionIndependentSourceKeysAndPipe','TestRetentionPairHolderProcess')
        assert selection == '^TestRetention(IndependentBinaryProcess|IndependentSourceKeysAndPipe|PairHolderProcess)$'
        binary = Path(env['NBSR_RETENTION_INDEPENDENT_BINARY_TEST'])
        assert binary == calls[0]
        assert binary.name == 'nbsr-commissioned-independent-lab'
        assert env['NBSR_RETENTION_INDEPENDENT_BINARY_SHA256'] == hashlib.sha256(binary.read_bytes()).hexdigest()
        assert env['NBSR_TEST_SYSTEMD_CREDENTIAL'] == '1'
        return True
    monkeypatch.setattr(ci.subprocess,'run',build)
    monkeypatch.setattr(ci,'run_tests',run)
    env={'NBSR_TEST_SYSTEMD_CREDENTIAL':'1'}
    assert ci.run_independent_process(tmp_path, ['-modfile=roadmap-join.mod','-tags=roadmap_fixture'], env)
    assert env['NBSR_RETENTION_INDEPENDENT_BINARY_TEST']==str(calls[0])


def test_held_supervisor_admission_requires_every_case_in_native_ci(monkeypatch):
    from types import SimpleNamespace
    from scripts.ci import check_linux_protected as ci

    monkeypatch.setattr(ci.sys, 'platform', 'linux')
    monkeypatch.setattr(ci.os, 'geteuid', lambda: 1000, raising=False)
    monkeypatch.setenv('GITHUB_ACTIONS', 'true')
    monkeypatch.setattr(ci.subprocess, 'run', lambda *a, **k: SimpleNamespace(returncode=0, stdout='systemd 256'))
    calls = []
    def capture(cwd, flags, package, names, seconds, env, selection=None):
        calls.append((package, names, selection))
        return True
    monkeypatch.setattr(ci, 'run_tests', capture)
    monkeypatch.setattr(ci, 'run_independent_process', lambda *a: True)
    monkeypatch.setattr(ci, 'run_commissioned_process_pair', lambda *a: True)
    assert ci.main() == 0
    name = 'TestHeldSupervisorAdmissionOneUse'
    expected = (name, *(f'{name}/{case}' for case in
                       ('valid', 'wrong_owner', 'wrong_proof', 'gateway_rejects', 'malformed')))
    assert ('./internal/authority', expected, f'^{name}$') in calls
    launch = 'TestHeldSupervisorLaunchRejectsUnpinnedOrCancelled'
    assert ('./internal/authority', (launch,), f'^{launch}$') in calls
    layout = 'TestHeldGraphicalButtonsLayout'
    assert ('./internal/authority', (layout,), f'^{layout}$') in calls
    reply = 'TestHeldSupervisorOpenReplyIsPublic'
    assert ('./internal/authority', (reply,), f'^{reply}$') in calls
    for public in ('TestHeldSupervisorPublicFrameNeverAcceptsRouteOrAdmin',
                   'TestHeldSupervisorPublicObservationsPreserveOriginalStream'):
        assert ('./internal/authority', (public,), f'^{public}$') in calls
    lane = 'TestHeldSupervisorPublicLaneNeverReturnsPrivateFields'
    assert ('./internal/authority', (lane, *(f'{lane}/{case}' for case in
            ('normal', 'admin', 'private_reply'))), f'^{lane}$') in calls
    frontend = 'TestHeldSupervisorFrontendRejectsUnpinnedOrAliasedPipes'
    assert ('./internal/authority', (frontend,), f'^{frontend}$') in calls
    launch = 'TestHeldSupervisorFrontendLaunchRequiresPublicOnlyMode'
    assert ('./internal/authority', (launch,), f'^{launch}$') in calls
    layout = 'TestHeldGraphicalButtonsLayout'
    assert ('./internal/authority', (layout,), f'^{layout}$') in calls
