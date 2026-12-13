"""Local-only contracts. No SSH, SCP, sockets, keys or worker execution."""

import contextlib
import io
import json
from pathlib import Path
import queue
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

import vm_pair as vm
from vm_pair_overlay import GO, RUST, overlay, pinned_sources

REPO = Path(__file__).resolve().parents[3]


class VmPairTests(unittest.TestCase):
    def setUp(self):
        # Mock SSH processes must never escape into a later package trial.
        self.enterContext(patch.object(vm, "processes", []))

    def test_two_session_peer_requires_complete_evidence_and_socket_cleanup(self):
        complete = b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 12 filtered out; finished in 1.01s"
        receipt = b"STAGE4_BOUND_PASS pending=4 streams=8 credits=64"
        handoff = b'PAIR_PRIVATE {"Endpoint":"10.77.0.1:4568","CA":[1],"Cert":[2],"Key":[3]}'
        peer = [
            b"STAGE4_SATURATION_PEER epoch=1 distinct_slots=64",
            b"PAIR_BOUND_STREAM peer=10.77.0.2:5001 stream=4 credit_slot=0",
            b"STAGE4_QUIC_APPLICATION_PASS requests=1 payload_match=true socket_released=true fixture_authority=true",
            handoff,
            b"PAIR_BOUND_STREAM peer=10.77.0.2:5002 stream=4 credit_slot=0",
            b"STAGE4_QUIC_APPLICATION_PASS requests=1 payload_match=true socket_released=true fixture_authority=true",
            complete,
        ]
        owner_rows = [receipt, b"PAIR_BOUND_OWNER sessions=2 owned=0 case=saturation", complete]
        for removed in [None, *range(len(peer))]:
            with self.subTest(removed=removed):
                driver = Mock()
                owner, server = Mock(), Mock()
                owner.wait.return_value = server.wait.return_value = 0
                rows = [row for index,row in enumerate(peer) if index != removed]
                args = (driver, "saturation", owner, iter(owner_rows), server, iter(rows), 4567)
                if removed is not None:
                    with self.assertRaises(ValueError):
                        vm.stage4.finish_bound_pair(*args)
                    driver.emit.assert_not_called()
                else:
                    vm.stage4.finish_bound_pair(*args)
                    self.assertEqual(driver.checked.call_count, 4)
                    self.assertEqual(driver.write.call_count, 1)
                    self.assertIn("both_sessions_application_sockets_absent",str(driver.emit.call_args_list))
                    self.assertNotIn("PAIR_PRIVATE",str(driver.emit.call_args_list))

    def test_stage4_manifest_detects_binary_drift(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("go-connector", "rust-stage3-live"):
                (root/name).write_bytes(b"named artifact fixture")
            (root/"test-inventory.json").write_text(json.dumps(sorted(vm.stage4.TESTS)))
            with patch.object(vm.stage4.native, "source_inventory", return_value=("a"*40, {"fixture.rs":"b"*64})):
                manifest = vm.stage4.receipt(REPO, root, "reconnect-after-expiry")
                (root/"manifest-reconnect-after-expiry.json").write_text(json.dumps(manifest))
                self.assertEqual(vm.stage4.check(REPO, root, "reconnect-after-expiry"), manifest)
                (root/"rust-stage3-live").write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    vm.stage4.check(REPO, root, "reconnect-after-expiry")

    def test_stage4_local_timeout_reaps_all_three_workers_without_pass(self):
        workers = []
        for _ in range(3):
            p = Mock(stdout=io.BytesIO(b""), returncode=None)
            p.poll.side_effect = lambda p=p: p.returncode
            p.kill.side_effect = lambda p=p: setattr(p, "returncode", -9)
            workers.append(p)
        with tempfile.TemporaryDirectory() as temporary, patch.object(vm.stage4.subprocess,"Popen",side_effect=workers), patch.object(vm.stage4,"orchestrate",side_effect=TimeoutError("named timeout fixture")):
            root = Path(temporary)
            self.assertFalse(vm.stage4.local(root, "reconnect-after-expiry", root/"evidence"))
            result = json.loads((root/"evidence/result.json").read_text())
        self.assertFalse(result["pass"])
        self.assertTrue(result["processes_reaped"])
        self.assertEqual(result["worker_exits"], [-9,-9,-9])
        for p in workers:
            p.kill.assert_called_once()
            p.wait.assert_called_once()

    def test_stage4_manifest_default_does_not_execute(self):
        argv = ["vm_pair.py", "--repo", str(REPO), "--artifacts", "unused", "--stage4-case", "reconnect-after-expiry"]
        with patch("sys.argv", argv), patch.object(vm.stage4, "check", return_value={}), patch.object(vm, "execute") as execute, contextlib.redirect_stdout(io.StringIO()):
            vm.main()
        execute.assert_not_called()

    def test_stage4_profile_stages_two_client_workers(self):
        staged = []
        with patch.object(vm, "stage", side_effect=lambda role, hashes: staged.append((role, list(vm.FILES[role])))), patch.object(vm.stage4, "execute_tests") as split, patch.object(vm.stage4, "preflight"):
            result = vm.execute({"profile":vm.stage4.PROFILE, "source_commit":"a"*40, "case":"reconnect-after-expiry", "artifacts":{}})
        split.assert_called_once()
        self.assertEqual(staged, [("client", ["go-connector", "rust-stage3-live"]), ("server", ["rust-stage3-live"])])
        self.assertEqual(result["profile"], vm.stage4.PROFILE)

    def test_stage6_current_scope_time_and_hash(self):
        import hashlib
        import vm_pair_stage5 as pair

        args = ["pair", "--stage6", "--profile", "development", "--enroll-initial",
                "--artifacts", ".", "--evidence", "unused", "--verified-local", "unused",
                "--local-current", "0" * 64]
        with patch("sys.argv", args), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            pair.main()
        self.assertEqual(ctx.exception.code, 2)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = dict(profile=pair.CURRENT, route=dict(now=100), bootstrap=dict(pair=dict(lower=100, upper=101)))
            raw = json.dumps(data).encode()
            (root / "epoch.json").write_bytes(raw)
            pin = hashlib.sha256(raw).hexdigest()
            with patch.object(pair.time, "time", return_value=123):
                self.assertEqual(pair.current_epoch(pin, root), 100)
                with self.assertRaisesRegex(ValueError, "digest"):
                    pair.current_epoch("0" * 64, root)
            for now in (99, 124):
                with patch.object(pair.time, "time", return_value=now), self.assertRaisesRegex(ValueError, "interval"):
                    pair.current_epoch(pin, root)

    def test_signed_matrix_requires_exact_revocation_and_service_receipts(self):
        import vm_pair_stage5 as pair

        epochs = [dict(case=name, epoch=100, sha256="a" * 64, grant_sha256=str(i) * 64)
                  for i, name in enumerate(pair.fixture.MATRIX)]
        pair.check_matrix(dict(cases=pair.expected_matrix(), epochs=epochs))
        for key, value in (("origin_requests", 1), ("connections", 1), ("origin_requests", False),
                           ("response", 200), ("verified_revocation", False), ("restart_denied", False)):
            rows = pair.expected_matrix()
            rows[2][key] = value
            with self.assertRaisesRegex(ValueError, "incomplete"):
                pair.check_matrix(dict(cases=rows, epochs=epochs))
        epochs[-1]["grant_sha256"] = epochs[0]["grant_sha256"]
        with self.assertRaisesRegex(ValueError, "reuse"):
            pair.check_matrix(dict(cases=pair.expected_matrix(), epochs=epochs))

    def test_live_transfer_exact_lengths_and_exclusive_creation(self):
        import lzma
        import subprocess
        import sys

        for raw, valid in [(b"ab123", True), (b"ab12", False), (b"ab1234", False)]:
            with tempfile.TemporaryDirectory() as tmp:
                def receive():
                    return subprocess.run([sys.executable, "-B", "-c", vm.RECEIVE_BUNDLE,
                                           json.dumps([["one", 2], ["two", 3]])], cwd=tmp,
                                          input=lzma.compress(raw), capture_output=True, timeout=4).returncode
                self.assertEqual(receive() == 0, valid)
                if valid:
                    self.assertEqual((Path(tmp) / "one").read_bytes(), b"ab")
                    self.assertEqual((Path(tmp) / "two").read_bytes(), b"123")
                    self.assertNotEqual(receive(), 0)

    def test_live_matrix_cannot_substitute_preissued_or_partial_receipts(self):
        import vm_pair_stage5 as pair

        epochs = [dict(case=name, epoch=100, sha256="a" * 64, grant_sha256=str(i) * 64,
                       persisted_start=True, dynamic_issue=True)
                  for i, name in enumerate(pair.fixture.MATRIX)]
        report = dict(profile=pair.LIVE, cases=pair.expected_matrix(), epochs=epochs)
        with self.assertRaisesRegex(ValueError, "live receipt"):
            pair.check_matrix(report)
        for i, entry in enumerate(epochs[1:], 1):
            entry.update(r2_sha256=str(i) * 64, revoked_restart_denied=True)
        pair.check_matrix(report)
        for key in ("dynamic_issue", "persisted_start", "revoked_restart_denied", "r2_sha256"):
            value = epochs[2].pop(key)
            with self.assertRaisesRegex(ValueError, "live receipt"):
                pair.check_matrix(report)
            epochs[2][key] = value

        # The Go job runs these receipt checks with Python's standard library only.
        route = "202122232425262728292a2b2c2d2e2f"

        report.update(split_process=True, dns_source="d" * 64, ingress=list(pair.fixture.MATRIX))
        for row in epochs:
            row.update(client_verified_and_reaped=True, dns_route=route)
        pair.check_split_receipts(report, "d" * 64, route)
        report["mode"] = "compose"
        with self.assertRaisesRegex(ValueError, "isolated workload"):
            pair.check_split_receipts(report, "d" * 64, route)
        report["workload_confirmed"] = list(pair.fixture.MATRIX)
        for key in ("direct_origin", "gateway_direct_origin", "workload_direct_origin"):
            with self.assertRaisesRegex(ValueError, "origin isolation"):
                pair.check_split_receipts(report, "d" * 64, route)
            report[key] = "ENETUNREACH"
        pair.check_split_receipts(report, "d" * 64, route)
        for target, key, bad in (
            (report, "workload_direct_origin", "ECONNREFUSED"),
            (report, "workload_confirmed", report["workload_confirmed"][:-1]),
            (report, "ingress", report["ingress"][::-1]),
            (report, "dns_source", "e" * 64),
            (report, "split_process", 1),
            (epochs[0], "client_verified_and_reaped", False),
            (epochs[-1], "dns_route", ""),
            (epochs[-1], "dns_route", "0" * 32),
        ):
            original = target[key]
            target[key] = bad
            with self.assertRaises(ValueError):
                pair.check_split_receipts(report, "d" * 64, route)
            target[key] = original

    def test_container_bootstrap_rejects_non_objects_and_duplicate_fields(self):
        from stage11_workload import IsolatedWorkload

        hello = b'{"PID":2,"Leaf":"fixture","Proof":"fixture"}'
        duplicate = b'{"Address":"wrong","Address":"10.203.17.2:1234","Epoch":10,' \
                    b'"Denied":false,"Server":"s","Issuer":"i","Grant":"g"}'
        for messages, expected in (
            ([b'["PID","Leaf","Proof"]'], 1),
            ([b'{"PID":1,"PID":2,"Leaf":"fixture","Proof":"fixture"}'], 1),
            ([hello, duplicate], 2),
        ):
            with self.subTest(messages=messages):
                rows = iter([b"WAIT allow", *messages])
                send = Mock()
                peer = IsolatedWorkload(("workload", None), lambda _: next(rows), send)
                with self.assertRaises(ValueError):
                    peer.exchange(("gateway", None), "allow", 10)
                self.assertEqual(send.call_count, expected)

    def test_container_handshake_rejects_wrong_route_and_missing_reap(self):
        from stage11_workload import IsolatedWorkload

        public = b'{"PID":2,"Leaf":"fixture","Proof":"fixture"}'
        admission = dict(Address="10.203.17.2:1234", Epoch=10, Denied=False,
                         Server="fixture", Issuer="fixture", Grant="fixture")

        def worker(data, tail):
            rows = iter([b"WAIT allow", public, json.dumps(data).encode(), b"PASS", tail])
            send = Mock()
            peer = IsolatedWorkload(("workload", None), lambda _: next(rows), send)
            return peer, send

        for change in (dict(Address="10.203.16.3:18081"), dict(Epoch=11), dict(Denied=True),
                       dict(Address="10.203.17.2:65536"), dict(extra=True)):
            peer, send = worker({**admission, **change}, b"REAPED allow")
            with self.assertRaises(ValueError):
                peer.exchange(("gateway", None), "allow", 10)
            self.assertEqual(send.call_count, 2)
        for tail in (b"REAPED normal", b"REAPED allow"):
            peer, _ = worker(admission, tail)
            peer.exchange(("gateway", None), "allow", 10)
            if tail == b"REAPED allow":
                peer.confirm("allow")
            with self.assertRaises(ValueError):
                peer.confirm("allow")


    def test_live_matrix_rejects_mixed_modes_before_start(self):
        import vm_pair_stage5 as pair

        args = ["pair", "--stage6", "--profile", "development", "--enroll-initial",
                "--artifacts", ".", "--evidence", "unused", "--live-development"]
        for extra in ([], ["--verified-local", "x", "--signed-matrix"],
                      ["--local-container", "a" * 64, "--verified-local", "x"],
                      ["--local-container", "a" * 64, "--local-restart"]):
            with patch("sys.argv", args + extra), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
                pair.main()
            self.assertEqual(ctx.exception.code, 2)

    def test_stage6_rejects_substituted_destination(self):
        import vm_pair_stage5 as pair
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for data in (None, b"{}", b"x" * 8193):
                if data is not None:
                    (root / pair.DESTINATION).write_bytes(data)
                with self.assertRaisesRegex(ValueError, "original destination"):
                    pair.check_destination(root)

    def test_stage6_replacement_cannot_select_remote_or_stage5(self):
        import vm_pair_stage5 as pair
        args = ["pair", "--local-restart", "--artifacts", ".", "--evidence", "unused"]
        for extra in ([], ["--stage6", "--profile", "development", "--enroll-initial", "--verified-local", "x"]):
            with patch("sys.argv", args + extra), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
                pair.main()
            self.assertEqual(ctx.exception.code, 2)

    def test_stage6_replacement_requires_native_confirmation(self):
        import vm_pair_stage5 as pair

        def worker(cmd, *, env, **kwargs):
            path = Path(cmd[cmd.index("--evidence") + 1])
            path.write_text(json.dumps(dict(profile=pair.STAGE6, mode="local", passed=True, workers_exit_zero=True,
                                            cases=[pair.DIRECT_CASE], runner="r", helpers=[], sha256={})))
            root = Path(env["NBSR_STAGE6_RESTART_DIR"])
            if env["NBSR_STAGE6_PHASE"] == "initial":
                (root / "prior").write_bytes(bytes(48))
            else:
                (root / "verified").write_bytes(b"wrong")

        with tempfile.TemporaryDirectory() as tmp, patch.object(pair.subprocess, "run", side_effect=worker):
            with self.assertRaisesRegex(ValueError, "replacement confirmation"):
                pair.local_restart(Path(tmp), Path(tmp) / "result")

    def test_stage6_rejects_substituted_test_signer(self):
        import stage5_local
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "test-only-session-ed25519-seed.hex").write_bytes(b"0" * 64)
            with self.assertRaisesRegex(ValueError, "public Core"):
                stage5_local.check_public_fixture(root)

    def test_stage6_application_requires_distinct_profile_and_exact_peer(self):
        good = dict(seq=1, endpoint="10.77.0.1:12345", registered=True, allow=True,
                    material=[[1], [2], [3]], profile="connector-stage6-split-v2", fixture=True)

        def check(row, remote=True):
            return vm.stage4.config(json.dumps(row).encode(), "app", "stage6", 1, remote)

        self.assertEqual(check(good), good)
        for mutation in (dict(profile=vm.stage4.PROFILE), dict(registered=False), dict(seq=2),
                      dict(allow=False), dict(fixture=False), dict(endpoint="10.77.0.2:12345")):
            with self.assertRaises(ValueError):
                check({**good, **mutation})
        with self.assertRaises(ValueError):
            check(good, remote=False)

    def test_stage4_configuration_rejects_wrong_phase_scope_and_bytes(self):
        good = {"seq":1,"endpoint":"127.0.0.1:12345","registered":False,"allow":False,"material":[[1],[2],[3]],"profile":vm.stage4.PROFILE,"fixture":True}
        def check(d, remote=False):
            return vm.stage4.config(json.dumps(d).encode(), "app", "reconnect-after-expiry", 1, remote)
        self.assertEqual(check(good), good)
        for mutation in ({"seq":2},{"seq":True},{"allow":True},{"registered":0},{"endpoint":"10.77.0.1:12345"},{"endpoint":"127.0.0.1:65536"},{"material":[[1],[2],[256]]},{"fixture":False},{"extra":1}):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                check(good | mutation)
        with self.assertRaises(ValueError):
            check(good, True)

    def test_stage4_socket_receipt_requires_exact_host_and_port(self):
        self.assertTrue(vm.stage4.socket_receipt(b"loopback_socket_released=10.77.0.2:12345", True))
        for line in (b"loopback_socket_released=127.0.0.1:12345", b"loopback_socket_released=10.77.0.2:0", b"loopback_socket_released=10.77.0.2:65536"):
            self.assertFalse(vm.stage4.socket_receipt(line, True))

    def test_stage4_duplicate_phase_and_stale_receipt_fail_closed(self):
        row = b'S4_APP_CONFIG '+json.dumps({"seq":1,"endpoint":"127.0.0.1:12345","registered":False,"allow":False,"material":[[1],[2],[3]],"profile":vm.stage4.PROFILE,"fixture":True}).encode()
        vm.stage4.vm = vm
        for lines in ([row,row], [row,b"S4_APP_GO 1"], [row,b"S4_APP_READ 2"], [row,b"S4_APP_READ 1"]):
            with self.subTest(lines=len(lines)), patch.object(vm,"each",return_value=iter(lines)), patch.object(vm,"write"), patch.object(vm.stage4,"next_receipt",return_value=b"S4_APP_DONE 2"):
                with self.assertRaises(ValueError):
                    vm.stage4.orchestrate(Mock(),Mock(),Mock(),Mock(),Mock(),Mock(),"reconnect-after-expiry")

    def test_split_workers_have_independent_receipts_and_reject_reuse(self):
        proc = Mock(stdout=io.BytesIO(b""))
        with patch.object(vm, "remaining", return_value=20), patch.object(vm.subprocess, "Popen", return_value=proc) as popen, patch.object(vm.threading, "Thread"), patch.object(vm, "processes", []), patch.object(vm, "started", set()), patch.object(vm, "worker_receipts", set()):
            for worker in ("registration", "application"):
                vm.start("client", "./fixture", worker=worker)
                command = popen.call_args.args[0][-1]
                self.assertIn(f"rm -f -- {worker}.exit && : > {worker}.started", command)
                self.assertIn(f"/{worker}.exit;", command)
            with self.assertRaises(ValueError):
                vm.start("client", "./fixture", worker="registration")
            for role, worker in (("unknown", "gateway"), ("client", "gateway"), ("server", "application"), ("client", "../worker"), ("client", "x;true")):
                with self.assertRaises(ValueError):
                    vm.start(role, "./fixture", worker=worker)
            self.assertEqual(popen.call_count, 2)

    def test_split_cleanup_requires_both_receipts_before_removing_either(self):
        receipts = {("client", "registration"), ("client", "application")}
        with patch.object(vm, "worker_receipts", receipts), patch.object(vm, "started", {"client"}), patch.object(vm, "removed", set()), patch.object(vm, "run", return_value=Mock(returncode=0, stdout=b"")) as run, patch.object(vm, "emit"):
            vm.cleanup("client")
            command = run.call_args.args[0][-1]
            deletion = command.index("rm -f")
            for worker in ("registration", "application"):
                self.assertLess(command.index(f"test -f {vm.ROOT}/{worker}.exit"), deletion)
            self.assertNotIn("test -f worker.exit && if", command)
            self.assertNotIn("rm -r", command)

    def test_split_cleanup_failure_retains_unconfirmed_status(self):
        with patch.object(vm, "worker_receipts", {("client", "registration"), ("client", "application")}), patch.object(vm, "started", {"client"}), patch.object(vm, "removed", set()), patch.object(vm, "run", return_value=Mock(returncode=5, stdout=b"")), patch.object(vm, "emit") as emit:
            with self.assertRaises(RuntimeError):
                vm.cleanup("client")
            self.assertNotIn("client", vm.removed)
            emit.assert_not_called()

    def test_composed_handoff_is_scoped_and_never_uses_public_endpoint(self):
        data={"Endpoint":"10.77.0.1:12345","Case":"allow","Now":1750000100,
              "CA":[1],"Cert":[1],"Key":[1],"ServerKey":[1]*32,"Request":[1]}
        def line(d):return b"STAGE3_HANDOFF "+json.dumps(d).encode()
        self.assertEqual(json.loads(vm.composed.handoff(line(data),"allow")),data)
        for changed in ({"Endpoint":"10.77.0.2:12345"},{"Endpoint":"example.com:12345"},{"Case":"r2-normal"},{"Now":100},{"extra":True}):
            with self.assertRaises(ValueError):
                vm.composed.handoff(line(data|changed),"allow")

    def test_composed_default_check_is_local_only(self):
        argv=["vm_pair.py","--repo",str(REPO),"--artifacts","unused","--composed-case","allow"]
        with patch("sys.argv",argv),patch.object(vm.composed,"check",return_value={}),patch.object(vm,"execute") as execute,contextlib.redirect_stdout(io.StringIO()):
            vm.main()
        execute.assert_not_called()

    def test_composed_profile_preserves_other_profiles_and_owned_staging(self):
        staged=[]
        def stage(role,hashes):staged.append((role,list(vm.FILES[role])))
        with patch.object(vm,"stage",side_effect=stage),patch.object(vm.composed,"execute_tests") as composed,patch.object(vm.stage3,"execute_tests") as native,patch.object(vm,"test") as positive:
            result=vm.execute({"profile":vm.composed.PROFILE,"source_commit":"a"*40,"case":"allow","artifacts":{}})
        self.assertEqual(staged,[("client",["go-connector"]),("server",["rust-stage3-live"])])
        composed.assert_called_once()
        native.assert_not_called()
        positive.assert_not_called()
        self.assertEqual(result["profile"],vm.composed.PROFILE)

    def test_each_sequential_worker_invalidates_previous_completion_receipt(self):
        proc = Mock(stdout=io.BytesIO(b""))
        with patch.object(vm, "remaining", return_value=20), patch.object(vm.subprocess, "Popen", return_value=proc) as popen, patch.object(vm.threading, "Thread"), patch.object(vm, "processes", []), patch.object(vm, "started", set()):
            for binary in vm.stage3.BINARIES:
                vm.start("server", "./" + binary)
                command = popen.call_args.args[0][-1]
                self.assertIn("rm -f -- worker.exit && : > worker.started && ./" + binary, command)
                self.assertLess(command.index("rm -f -- worker.exit"), command.index("./" + binary))
                self.assertIn('code=$?;', command)

    def test_stage3_summary_requires_exact_inventory_without_skips_or_filters(self):
        names = {"native_one", "native_two"}
        self.assertEqual(vm.stage3.validate_line(b"test native_one ... ok", names), "native_one")
        self.assertEqual(vm.stage3.validate_line(b"test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s", names), "summary")
        for line in (b"test unexpected ... ok", b"test native_one ... ignored", b"test native_one ... FAILED",
                     b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.02s",
                     b"private diagnostic"):
            with self.assertRaises(ValueError):
                vm.stage3.validate_line(line, names)

    def test_stage3_manifest_binds_untracked_input_hashes_binary_and_inventory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in vm.stage3.BINARIES:
                (root / name).write_bytes(b"explicit local binary fixture")
            inventory = {k:sorted(v) for k,v in vm.stage3.REQUIRED.items()}
            (root / "test-inventory.json").write_text(json.dumps(inventory))
            with patch.object(vm.stage3, "source_inventory", return_value=("a"*40, {"new-native-input.rs":"b"*64})):
                receipt = vm.stage3.receipt(REPO, root)
                (root / "manifest.json").write_text(json.dumps(receipt))
                self.assertEqual(vm.stage3.check(REPO, root), receipt)
                inventory["rust-stage3"].pop()
                (root / "test-inventory.json").write_text(json.dumps(inventory))
                with self.assertRaises(ValueError):
                    vm.stage3.check(REPO, root)
                (root / "test-inventory.json").write_text(json.dumps({k:sorted(v) for k,v in vm.stage3.REQUIRED.items()}))
                (root / "rust-stage3").write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    vm.stage3.check(REPO, root)

    def test_stage3_default_check_does_not_contact_vm(self):
        with tempfile.TemporaryDirectory() as temporary:
            argv = ["vm_pair.py", "--repo", str(REPO), "--artifacts", temporary, "--stage3-tests"]
            with patch("sys.argv", argv), patch.object(vm.stage3, "check", return_value={}), patch.object(vm, "execute") as execute:
                with contextlib.redirect_stdout(io.StringIO()):
                    vm.main()
            execute.assert_not_called()

    def test_stage3_profile_reuses_staging_but_not_historical_summaries(self):
        with patch.object(vm, "stage") as stage, patch.object(vm, "test") as positive, patch.object(vm, "test_authority") as historical, patch.object(vm.stage3, "execute_tests") as native:
            result = vm.execute({"profile":vm.stage3.PROFILE, "source_commit":"a"*40, "artifacts":{}})
        self.assertEqual(stage.call_count, 2)
        native.assert_called_once()
        historical.assert_not_called()
        positive.assert_not_called()
        self.assertEqual(result["profile"], vm.stage3.PROFILE)
        self.assertEqual(result["ready"], "NOT_ESTABLISHED")

    def test_stage3_cleanup_requires_empty_task_owned_fixture_directory(self):
        vm.started.add("server")
        try:
            with patch.object(vm, "run", return_value=Mock(returncode=0, stdout=b"")) as run, patch.object(vm, "emit"):
                vm.cleanup("server")
            command = run.call_args.args[0][-1]
            self.assertIn("test -f worker.exit", command)
            self.assertIn("fixture-tmp", command)
            self.assertIn('rmdir -- "$d" || exit 4', command)
            self.assertNotIn("rm -r", command)
        finally:
            vm.started.discard("server")

    def test_failed_authority_record_validation_leaves_no_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with patch("sys.argv", ["vm_pair.py", "--repo", str(REPO), "--artifacts", str(root), "--authority-tests", "--record-artifacts"]), patch.object(vm, "authority_receipt", side_effect=ValueError("invalid build source")):
                with self.assertRaises(ValueError):
                    vm.main()
            self.assertFalse((root / "manifest.json").exists())

    def test_authority_native_receipts_require_every_r1_test_and_full_summary(self):
        expected = set(vm.AUTHORITY_TESTS)
        for name in expected:
            self.assertEqual(vm.validate_authority_line(f"test {name} ... ok".encode()), name)
        self.assertEqual(vm.validate_authority_line(b"test result: ok. 41 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s"), "authority_summary")
        for line in [b"test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 41 filtered out; finished in 0.01s",
                     f"test {next(iter(expected))} ... FAILED".encode()]:
            with self.assertRaises(ValueError):
                vm.validate_authority_line(line)
        self.assertIsNone(vm.validate_authority_line(b"private diagnostic must not be logged"))

    def test_authority_profile_does_not_run_handoff_or_change_positive_default(self):
        with patch.object(vm, "stage") as stage, patch.object(vm, "test") as positive, patch.object(vm, "test_authority") as native:
            vm.execute({"profile": vm.AUTHORITY_PROFILE, "source_commit": "a" * 40, "artifacts": {}})
        native.assert_called_once()
        positive.assert_not_called()
        self.assertEqual(stage.call_count, 2)

    def test_authority_artifacts_bind_source_patch_and_binary(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "rust-authority").write_bytes(b"fixture")
            def git(args, **unused):
                if "rev-parse" in args:
                    return b"a" * 40 + b"\n"
                if "diff" in args or "ls-files" in args:
                    self.assertIn("vectors/connector-registration-development-v1/request.cbor", args)
                    self.assertIn("vectors/federation-v0.1/signed-vectors.json", args)
                return b""
            with patch.object(vm.subprocess, "check_output", side_effect=git):
                receipt = vm.authority_receipt(REPO, root)
                (root / "manifest.json").write_text(json.dumps(receipt))
                self.assertEqual(vm.check_authority_artifacts(REPO, root), receipt)
                receipt["source_patch_sha256"] = "0" * 64
                (root / "manifest.json").write_text(json.dumps(receipt))
                with self.assertRaises(ValueError):
                    vm.check_authority_artifacts(REPO, root)
                receipt = vm.authority_receipt(REPO, root)
                (root / "manifest.json").write_text(json.dumps(receipt))
                (root / "rust-authority").write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    vm.check_authority_artifacts(REPO, root)

    def test_authority_worker_missing_receipt_rejects_without_logging_output(self):
        proc = Mock()
        proc.wait.return_value = 0
        with patch.object(vm, "start", return_value=(proc, object())), patch.object(vm, "each", return_value=iter([b"private data"])), patch.object(vm, "remaining", return_value=20), contextlib.redirect_stdout(io.StringIO()) as output:
            with self.assertRaises(ValueError):
                vm.test_authority()
        self.assertNotIn("private", output.getvalue())

    def test_authority_default_check_remains_local_only(self):
        with patch("sys.argv", ["vm_pair.py", "--repo", str(REPO), "--artifacts", "unused", "--authority-tests"]), patch.object(vm, "check_authority_artifacts", return_value={}), patch.object(vm, "execute") as execute, contextlib.redirect_stdout(io.StringIO()):
            vm.main()
        execute.assert_not_called()

    def test_overlay_matches_pinned_source_and_keeps_lifecycle_checks(self):
        original = pinned_sources(REPO)
        go, rust = overlay(*original)
        self.assertIn("local := net.IPv4(10, 77, 0, 2)", go)
        self.assertIn('c.Case != "positive"', go)
        self.assertIn('host != "10.77.0.1"', go)
        self.assertIn('os.Getenv("NBSR_CONNECTOR_DOCKER_ENDPOINT") != ""', go)
        self.assertIn('endpoint_at(p, "10.77.0.1:0".parse().unwrap())', rust)
        for check in (
            '"child FIN after validated renewal"',
            "gateway.finish_cleanup(&t).unwrap()",
            "assert!(gateway.owner.is_none())",
            '"Rust UDP socket released"',
            '"CONNECTOR_EXIT_0_SOCKET_RELEASED"',
        ):
            self.assertIn(check, rust)
        self.assertNotIn('env!("CARGO_MANIFEST_DIR")', rust)
        self.assertNotIn("Command::new(binary)", rust)
        self.assertNotIn("child.0", rust)
        self.assertIn("pub mod docker;", rust)
        with self.assertRaises(ValueError):
            overlay(original[0].replace("local := net.IPv4(127, 0, 0, 1)", "changed"), original[1])

    def test_handoff_and_cleanup_reject_wrong_values(self):
        self.assertEqual(vm.validate_handoff({"Case": "positive", "Endpoint": "10.77.0.1:1234"}), "1234")
        for case, endpoint in [
            ("negative", "10.77.0.1:1234"),
            ("positive", "10.77.0.2:1234"),
            ("positive", "10.77.0.1:22"),
            ("positive", "10.77.0.1:65536"),
        ]:
            with self.assertRaises(ValueError):
                vm.validate_handoff({"Case": case, "Endpoint": endpoint})
        self.assertTrue(vm.valid_client_cleanup(b"loopback_socket_released=10.77.0.2:1234"))
        self.assertFalse(vm.valid_client_cleanup(b"loopback_socket_released=10.77.0.2:0"))
        for line in (
            b"SPHERE_GATEWAY_CLEANUP gateway_socket_released=false owner_count=0",
            b"SPHERE_GATEWAY_CLEANUP gateway_socket_released=true owner_count=1",
            b"SPHERE_CONNECTOR_PASS synthetic_authority=false",
            b"SPHERE_PEER 10.77.0.3:1234 -> 10.77.0.1:1234",
            b"test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.00s",
        ):
            with self.assertRaises(ValueError):
                vm.validate_server_line(line, "1234")
        self.assertEqual(
            vm.validate_server_line(b"SPHERE_GATEWAY_CLEANUP gateway_socket_released=true owner_count=0", "1234"),
            "gateway_cleanup_verified",
        )
        self.assertIsNone(vm.validate_server_line(b"private fixture secret", "1234"))

    def test_shared_deadline_includes_cleanup(self):
        with (
            patch.object(vm.time, "monotonic", return_value=94),
            patch.object(vm, "WORK_END", 95),
            patch.object(vm, "TOTAL_END", 120),
            patch.object(vm, "CLEANING", False),
        ):
            self.assertEqual(vm.remaining(35), 1)
            with patch.object(vm, "CLEANING", True):
                self.assertEqual(vm.remaining(35), 26)
            with patch.object(vm.time, "monotonic", return_value=121):
                with self.assertRaises(TimeoutError):
                    vm.remaining(1)

    def test_output_overflow_fails_without_blocking(self):
        q = queue.Queue()
        q.overflow = threading.Event()
        q.overflow.set()
        with patch.object(vm, "remaining", return_value=1):
            with self.assertRaises(RuntimeError):
                list(vm.each(q, 1))

    def test_cleanup_requires_remote_exit_and_preserves_failure(self):
        with patch.object(vm, "started", {"client"}), patch.object(vm, "run") as run:
            run.return_value = Mock(returncode=5)
            with self.assertRaises(RuntimeError):
                vm.cleanup("client")
            self.assertIn("test -f worker.exit &&", run.call_args.args[0][-1])

    def test_output_failure_while_waiting_cannot_look_like_clean_eof(self):
        q = Mock(overflow=threading.Event())

        def failed_read(**unused):
            q.overflow.set()
            return None

        q.get.side_effect = failed_read
        with patch.object(vm, "remaining", return_value=1):
            with self.assertRaises(RuntimeError):
                list(vm.each(q, 1))

    def test_failed_trial_retains_safe_error_and_uncertain_cleanup(self):
        def failed_stage(role, hashes):
            vm.attempted.add(role)
            vm.created.add(role)
            raise ValueError("PRIVATE KEY MUST NOT APPEAR")

        with patch.object(vm, "stage", side_effect=failed_stage), patch.object(vm, "cleanup", side_effect=RuntimeError("PRIVATE ENDPOINT")):
            result = vm.execute({"artifacts": {}})
        self.assertFalse(result["pass"])
        self.assertFalse(result["cleanup_confirmed"])
        self.assertEqual(result["errors"], ["trial:ValueError", "client_cleanup:RuntimeError"])
        self.assertNotIn("PRIVATE", json.dumps(result))

    def test_staging_pins_transfer_to_validated_hash(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "go-connector"
            binary.write_bytes(b"validated")
            expected = {"go-connector": vm.hashlib.sha256(b"validated").hexdigest()}
            commands = []

            def local_fake_run(args, *unused):
                commands.append(args)
                if args[0] == "scp":
                    binary.write_bytes(b"replaced-during-transfer")
                return Mock(returncode=0)

            with (
                patch.object(vm, "HERE", root),
                patch.object(vm, "run", side_effect=local_fake_run),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                vm.stage("client", expected)
                self.assertIn("-C",next(command for command in commands if command[0]=="scp"))
                self.assertIn(expected["go-connector"], commands[-1][-1])
                self.assertNotIn(vm.hashlib.sha256(binary.read_bytes()).hexdigest(), commands[-1][-1])
                commands.clear()
                with self.assertRaises(ValueError):
                    vm.stage("client", expected)
                self.assertEqual(commands, [])

    def test_stdin_close_failure_does_not_skip_reap(self):
        proc = Mock()
        proc.stdin.closed = False
        proc.stdin.close.side_effect = BrokenPipeError("private detail")
        proc.poll.side_effect = [None, -9]
        proc.wait.side_effect = [vm.subprocess.TimeoutExpired("ssh", 2), -9]

        def trial():
            vm.processes.append(proc)

        with patch.object(vm, "stage"), patch.object(vm, "test", side_effect=trial):
            result = vm.execute({"artifacts": {}})
        proc.kill.assert_called_once()
        self.assertEqual(proc.wait.call_count, 2)
        self.assertFalse(result["pass"])
        self.assertIn("local_stdin_close:BrokenPipeError", result["errors"])
        self.assertNotIn("private detail", json.dumps(result))

    def test_expired_cleanup_budget_still_attempts_kill(self):
        proc = Mock(stdin=None)
        proc.poll.return_value = None

        def trial():
            vm.processes.append(proc)

        with (
            patch.object(vm, "stage"),
            patch.object(vm, "test", side_effect=trial),
            patch.object(vm, "remaining", side_effect=TimeoutError),
        ):
            result = vm.execute({"artifacts": {}})
        proc.kill.assert_called_once()
        self.assertFalse(result["cleanup_confirmed"])
        self.assertFalse(result["pass"])

    def test_artifact_validation_rejects_tampering(self):
        originals = pinned_sources(REPO)
        patched = overlay(*originals)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("go-connector", "rust-gateway", "request.cbor"):
                (root / name).write_bytes(b"fixture")
            record = {
                "base_sha": vm.BASE,
                "synthetic_authority": True,
                "source_sha256": dict(zip((GO, RUST), map(vm.digest, originals))),
                "overlay_sha256": dict(zip((GO, RUST), map(vm.digest, patched))),
                "artifacts": {name: vm.hashlib.sha256(b"fixture").hexdigest() for name in ("go-connector", "rust-gateway", "request.cbor")},
            }
            (root / "manifest.json").write_text(json.dumps(record))
            with (
                patch.object(vm, "pinned_sources", return_value=originals),
                patch.object(vm.subprocess, "check_output", return_value=b"fixture"),
            ):
                self.assertEqual(vm.check_artifacts(REPO, root), record)
                record["private"] = "DO_NOT_LOG"
                (root / "manifest.json").write_text(json.dumps(record))
                self.assertNotIn("DO_NOT_LOG", json.dumps(vm.check_artifacts(REPO, root)))
                (root / "go-connector").write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    vm.check_artifacts(REPO, root)
                (root / "go-connector").write_bytes(b"fixture")
                record["base_sha"] = "old-sha"
                (root / "manifest.json").write_text(json.dumps(record))
                with self.assertRaises(ValueError):
                    vm.check_artifacts(REPO, root)

    def test_default_cli_is_local_only(self):
        with (
            patch("sys.argv", ["vm_pair.py", "--repo", str(REPO), "--artifacts", "unused"]),
            patch.object(vm, "check_artifacts", return_value={}),
            patch.object(vm, "execute") as execute,
            patch.object(vm.subprocess, "Popen") as popen,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            vm.main()
        execute.assert_not_called()
        popen.assert_not_called()

    def test_prepare_writes_only_new_local_overlay_copies(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "overlay"
            with (
                patch("sys.argv", ["vm_pair.py", "--repo", str(REPO), "--prepare", str(destination)]),
                patch.object(vm, "source_receipt", return_value=(pinned_sources(REPO), overlay(*pinned_sources(REPO)))),
                patch.object(vm, "execute") as execute,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                vm.main()
                self.assertEqual((destination / GO).read_text(), overlay(*pinned_sources(REPO))[0])
                self.assertEqual((destination / RUST).read_text(), overlay(*pinned_sources(REPO))[1])
                with self.assertRaises(FileExistsError):
                    vm.main()
            execute.assert_not_called()

    def test_composed_does_not_start_workers_without_remaining_budget(self):
        with patch.object(vm,"remaining",return_value=29), patch.object(vm,"start") as start:
            with self.assertRaisesRegex(TimeoutError,"insufficient remaining"):
                vm.composed.execute_tests(vm,{"case":"allow"})
        start.assert_not_called()

    def test_composed_flow_requires_both_receipts_and_redacts_handoff(self):
        def output(lines):
            q = queue.Queue()
            q.overflow = threading.Event()
            for line in lines:
                q.put(line)
            q.put(None)
            return q
        config = {"Endpoint":"10.77.0.1:1234", "Case":"allow", "Now":1750000100,
                  **{key:[1,2,3] for key in ("CA","Cert","Key","ServerKey","Request")}}
        for missing in (False, True):
            client = Mock(stdin=io.BytesIO())
            server = Mock(stdin=io.BytesIO())
            client.wait.return_value = server.wait.return_value = 0
            cq = output([b"STAGE3_CLIENT_READY", b"loopback_socket_released=10.77.0.2:4567",
                         *([] if missing else [b"STAGE3_CONNECTOR_PASS owner_count=0 socket_released=true gateway_policy=supplied_fixture"]), b"PASS"])
            sq = output([b"", b"running 1 test", b"test native_go_rust_commissioned_control ... ",
                         b"STAGE3_HANDOFF "+json.dumps(config).encode(),
                         b"STAGE3_CONTROL_PASS case=allow native_authority=true fixture_sources=true real_tls_exporter=true owner_count=0 socket_released=true",
                         b"ok", b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 78 filtered out; finished in 1.00s"])
            with patch.object(vm, "start", side_effect=[(client,cq),(server,sq)]), patch.object(vm,"remaining",return_value=30), patch.object(vm,"EVENTS",[]), contextlib.redirect_stdout(io.StringIO()) as printed:
                if missing:
                    with self.assertRaisesRegex(ValueError,"connector result incomplete"):
                        vm.composed.execute_tests(vm, {"case":"allow","excluded_component_tests":78})
                else:
                    vm.composed.execute_tests(vm, {"case":"allow","excluded_component_tests":78})
                    self.assertEqual(len(vm.EVENTS),2)
                self.assertNotIn("10.77.",printed.getvalue())
                self.assertNotIn("STAGE3_HANDOFF",printed.getvalue())

    def test_positive_flow_uses_exact_test_and_redacts_private_handoff(self):
        def output(lines):
            q = queue.Queue()
            q.overflow = threading.Event()
            for line in lines:
                q.put(line)
            q.put(None)
            return q

        client = Mock(stdin=io.BytesIO())
        server = Mock(stdin=io.BytesIO())
        client.wait.return_value = server.wait.return_value = 0
        cq = output([b"CLIENT_READY", b"loopback_socket_released=10.77.0.2:4567"])
        sq = output(
            [
                b'SPHERE_HANDOFF {"Case":"positive","Endpoint":"10.77.0.1:1234","Key":"PRIVATE"}',
                b"SPHERE_PEER 10.77.0.2:4567 -> 10.77.0.1:1234",
                b"SPHERE_GATEWAY_CLEANUP gateway_socket_released=true owner_count=0",
                b"SPHERE_CONNECTOR_PASS synthetic_authority=true",
                b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 1.00s",
            ]
        )
        with (
            patch.object(vm, "start", side_effect=[(client, cq), (server, sq)]) as start,
            patch.object(vm, "remaining", return_value=30),
            patch.object(vm, "EVENTS", []),
            contextlib.redirect_stdout(io.StringIO()) as printed,
        ):
            vm.test()
            self.assertIn("--exact isolated_go_rust_control_registration", start.call_args.args[1])
            self.assertNotIn("PRIVATE", printed.getvalue())
            self.assertNotIn("10.77.", printed.getvalue())
            self.assertIn("one_test_passed", vm.EVENTS)


if __name__ == "__main__":
    unittest.main()
