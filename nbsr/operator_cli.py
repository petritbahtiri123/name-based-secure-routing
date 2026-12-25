"""Operator terminal for local NBSR development and isolated rehearsals."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

_ROLES = ("gateway", "connector", "origin", "application")
_STATES = {"created", "running", "paused", "restarting", "removing", "exited", "dead"}
_PROJECT = re.compile(r"nbsr-s7-[0-9a-f]{12}")
_FORMAT = (
    '{"project":{{json (.Label "com.docker.compose.project")}},'
    '"component":{{json (.Label "com.docker.compose.service")}},"state":{{json .State}}}'
)
_WINDOWS_LAB = sys.platform == "win32"
_GUIDED = ("enroll", "grant", "rehearse-revoke", "status", "export")
_GUIDED_HELP = "quickstart      Create a fresh Windows loopback lab\nenroll          Register a test device\ngrant           Prove a separate grant reaches the synthetic app\nrehearse-revoke Verify selective revocation\nstatus          Show the recorded lab stage\nlogs            Show this shell's lab action results\nexport          Save a redacted evidence.json after all steps\n"
_HELP = "get components  Show live Docker lifecycle for this instance\nlab             Open the isolated revocation rehearsal\nlab-live        Add a synthetic device after gateway startup\nlab-restart     Prove restart in the isolated lab\nlab-resolve     Rehearse local QUIC; --service NAME.test selects the name\nhelp            List commands\nexit            Leave the terminal"


class ObservationError(ValueError):
    pass


def docker_snapshot(project: str) -> str:
    """Inspect only the selected local development project's Docker containers."""
    if not _PROJECT.fullmatch(project):
        raise ObservationError("invalid development project")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("DOCKER_", "COMPOSE_"))}
    context = "desktop-linux" if os.name == "nt" else "default"
    cli = ["docker", "--context", context]

    def run(*words: str) -> str:
        return subprocess.run(
            [*cli, *words], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True, timeout=5
        ).stdout

    endpoint = run("context", "inspect", context, "--format", "{{.Endpoints.docker.Host}}").strip()
    if not endpoint.startswith("npipe:////./pipe/" if os.name == "nt" else "unix:///"):
        raise ObservationError("local Docker context required")
    return run("ps", "-a", "--filter", f"label=com.docker.compose.project={project}", "--format", _FORMAT)


def get_components(project: str) -> int:
    try:
        raw = docker_snapshot(project)
        if len(raw) > 4096:
            raise ObservationError("unexpected instance inventory")
        states: dict[str, str] = {}
        for line in raw.splitlines():
            row = json.loads(line)
            if not isinstance(row, dict) or set(row) != {"project", "component", "state"} or row["project"] != project:
                raise ObservationError("unexpected instance inventory")
            role, state = row["component"], row["state"]
            if (not isinstance(role, str) or not isinstance(state, str) or role not in _ROLES
                    or role in states or state not in _STATES):
                raise ObservationError("ambiguous component state")
            states[role] = state
    except ObservationError as exc:
        print(f"nbsrctl: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, subprocess.SubprocessError):
        print("nbsrctl: live Docker state unavailable", file=sys.stderr)
        return 2
    print(f"{project}: live Docker lifecycle (authorization readiness not checked)")
    for role in _ROLES:
        print(f"{role}\t{states.get(role, 'missing')}")
    return 0


def run_fixture(*args: str) -> int:
    launcher = Path(__file__).resolve().parents[1] / "deploy" / "single-instance" / "package.py"
    if not launcher.is_file():
        print("nbsrctl: use a source checkout for the local lab", file=sys.stderr)
        return 2
    try:
        return subprocess.run([sys.executable, "-B", str(launcher), *args], check=False).returncode
    except OSError:
        print("nbsrctl: could not start the local lab", file=sys.stderr)
        return 2


def _fixture_report(*args: str) -> tuple[int, dict]:
    launcher = Path(__file__).resolve().parents[1] / "deploy" / "single-instance" / "package.py"
    result = subprocess.run(
        [sys.executable, "-B", str(launcher), *args], stdin=subprocess.DEVNULL,
        capture_output=True, encoding="utf-8", timeout=100, check=False,
    )
    report = json.loads(result.stdout)
    if not isinstance(report, dict):
        raise ValueError("invalid lab report")
    return result.returncode, report


def _quickstart() -> Path | None:
    if not _WINDOWS_LAB:
        print("Quickstart needs Windows with protected device storage. Use help for other commands.", file=sys.stderr)
        return None
    template = Path(__file__).resolve().parents[1] / "deploy" / "single-instance" / "config.example.json"
    if not template.is_file() or not shutil.which("go"):
        print("Quickstart needs a source checkout and Go on PATH with the project's dependencies cached.",
              file=sys.stderr)
        return None
    try:
        config = json.loads(template.read_bytes())
        config["origin"]["services"][0]["target"].update(host="127.0.0.1", port=18761)
        work = Path(tempfile.mkdtemp(prefix="nbsr-quickstart-")).resolve(strict=True)
        with (work / "app.json").open("x", encoding="utf-8") as dest:
            json.dump(config, dest)
    except (OSError, ValueError, KeyError, IndexError):
        print("Could not create the local lab workspace.", file=sys.stderr)
        return None
    print(f"Local synthetic lab workspace: {work}")
    print("No production access. Type enroll, grant, rehearse-revoke, then export. Type logs at any time.")
    return work


def _guided_action(work: Path, action: str) -> str:
    try:
        code, report = _fixture_report("lab-access", action, "--config", str(work / "app.json"),
                                      "--session", str(work / "lab-first"))
        if code or report.get("passed") is not True:
            return "FAILED: check status, step order, Go cache, and local port 18761."
        if action == "export":
            if report.get("format") != "nbsr-lab-evidence-v1":
                return "FAILED: no valid redacted evidence."
            # Use the lab export, never copy raw receipts or subprocess output.
            fields = ("format", "mode", "passed", "ready", "pilot_authorized", "recorded_stage",
                      "effective_app", "restart_verified", "config_sha256", "receipt_authenticity_verified", "checks")
            evidence = {key: report[key] for key in fields}
            with (work / "evidence.json").open("x", encoding="utf-8") as dest:
                json.dump(evidence, dest, indent=2)
            return "PASS: saved redacted evidence.json."
        if action == "status":
            stage = report.get("recorded_stage")
            if stage in ("NOT_STARTED", "ENROLLED", "GRANT_REHEARSED", "SELECTIVE_REVOCATION_REHEARSED"):
                return f"PASS: {stage} (lab receipts only)."
            return "FAILED: invalid recorded stage."
        return {
            "enroll": "PASS: device enrolled; no app traffic. Next: grant.",
            "grant": "PASS: one app request allowed. Next: rehearse-revoke.",
            "rehearse-revoke": "PASS: A stopped and denied on retry; B continued. Next: export.",
        }[action]
    except FileExistsError:
        return "FAILED: evidence.json already exists; it was not overwritten."
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return "FAILED: lab result unavailable; check the source checkout and local prerequisites."


def start_preflight(config: str, *, local: bool = False) -> int:
    """Check configuration; never substitute the lab for an unavailable runtime."""
    validator = Path(__file__).resolve().parents[1] / "deploy" / "single-instance" / "validate_config.py"
    reason, code = "config_check_unavailable", 2
    try:
        checked = subprocess.run(
            [sys.executable, "-B", str(validator), "--json", *(("--operator-local",) if local else ()), config],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5, check=False,
        )
        report = json.loads(checked.stdout)
        if checked.returncode == 0 and report == {
            "status": "CONFIG_VALID_OFFLINE", "ready": False,
            "references_verified": False, "service_count": 1,
        }:
            reason, code = "operator_authority_unavailable", 1
        elif checked.returncode == 2 and isinstance(report, dict) and report.get("status") == "CONFIG_INVALID":
            reason = "config_invalid"
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    print(json.dumps(dict(status="START_BLOCKED", reason=reason, ready=False, references_verified=False)))
    return code


_RUNTIME_FILES = ("gateway-exe", "policy", "retained-state", "tls-cert", "tls-key")
_AUTHORITY_FILES = ("authority-exe", "authority-state", "authority-key")
_RUNTIME_FLAGS = (*_RUNTIME_FILES, *_AUTHORITY_FILES)


def start_local_runtime(args) -> int:
    """An explicit installed runtime; never invoke a fixture or compile on start."""
    names = ("config", *_RUNTIME_FILES, *(name for name in _AUTHORITY_FILES if getattr(args, name.replace("-", "_"))))
    try:
        files = {name: Path(getattr(args, name.replace("-", "_"))).resolve(strict=True) for name in names}
        if any(not p.is_file() for p in files.values()):
            raise OSError("expected files")
        if any(str(p).startswith(("//", "\\")) for p in files.values()):
            raise OSError("expected local files")
        command = [str(files["gateway-exe"])]
        for name in names:
            if name != "gateway-exe":
                command.extend(("--" + name, str(files[name])))
        if args.run_seconds is not None:
            command.extend(("--run-seconds", str(args.run_seconds)))
        return subprocess.run(command, stdin=subprocess.DEVNULL, check=False).returncode
    except KeyboardInterrupt:
        return 130
    except (OSError, RuntimeError):
        print(json.dumps(dict(status="START_BLOCKED", reason="runtime_input_unavailable", ready=False)))
        return 2


def run_lab() -> int:
    return run_fixture("lab-terminal")


def run_resolver_lab() -> int:
    if not _WINDOWS_LAB:
        print("nbsrctl: lab-resolve currently requires Windows.", file=sys.stderr)
        return 2
    runner = Path(__file__).resolve().parents[1] / "scripts" / "ci" / "check_local_resolver.py"
    try:
        return subprocess.run([sys.executable, "-B", str(runner)], stdin=subprocess.DEVNULL, check=False).returncode
    except KeyboardInterrupt:
        return 130
    except OSError:
        print("nbsrctl: could not start the resolver lab.", file=sys.stderr)
        return 2


def _lab_service_name(name: str) -> str:
    if len(name) > 253 or not name.endswith(".test") or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in name.split(".")
    ):
        raise argparse.ArgumentTypeError("use a local .test service name, e.g. orders.nbsr.test")
    return name


def run_named_resolver_lab(name: str, app: str | None = None) -> int:
    if not _WINDOWS_LAB:
        print("nbsrctl: lab-resolve currently requires Windows.", file=sys.stderr)
        return 2
    runner = Path(__file__).resolve().parents[1] / "scripts" / "ci" / "check_local_operator.py"
    try:
        print(f"Preparing one signed lab grant for {name}.", file=sys.stderr, flush=True)
        result = subprocess.run(
            [sys.executable, "-B", str(runner), "--resolver", "--service", name, *(("--app", app) if app else ())],
            stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8", check=False,
        )
        passed = (result.returncode == 0
                  and "--- PASS: TestInstalledStartServesResolverBoundOrigin " in result.stdout
                  and "actual nbsrctl start admitted real QUIC" in result.stdout)
        print(json.dumps(dict(mode="isolated-named-resolver-installation", service=name, passed=passed,
                              **({"app": app} if app else {}),
                              cleanup_confirmed=passed, ready=False, pilot_authorized=False)))
        return 0 if passed else 2
    except (OSError, ValueError):
        print("nbsrctl: named resolver lab could not run.", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


def run_split_admin(profile: str, rbac_policy: str | None = None) -> int:
    launcher = Path(__file__).resolve().parents[1] / "scripts" / "lab" / "split_pair_shell.py"
    if not launcher.is_file():
        print("nbsrctl: isolated split lab files unavailable", file=sys.stderr)
        return 2
    try:
        command = ["admin-https", profile] if rbac_policy is None else ["admin-https-rbac", profile, rbac_policy]
        return subprocess.run([sys.executable, "-B", str(launcher), *command], check=False).returncode
    except OSError:
        print("nbsrctl: could not start the isolated admin lab", file=sys.stderr)
        return 2


def run_desktop_control(binary: str, rbac_policy: str | None = None, gateway_binary: str | None = None) -> int:
    launcher = Path(__file__).resolve().parents[1] / "scripts" / "lab" / "desktop_control.py"
    if not launcher.is_file():
        print("nbsrctl: isolated desktop control lab files unavailable", file=sys.stderr)
        return 2
    try:
        command = [binary]
        if rbac_policy:
            command.extend(["--rbac-policy", rbac_policy])
        if gateway_binary:
            command.extend(["--gateway-binary", gateway_binary])
        return subprocess.run([sys.executable, "-B", str(launcher), *command], check=False).returncode
    except OSError:
        print("nbsrctl: isolated desktop control lab unavailable", file=sys.stderr)
        return 2


def run_operator_socket(path: str, expected_uid: int) -> int:
    launcher = Path(__file__).resolve().parents[1] / "scripts" / "lab" / "operator_access.py"
    if not launcher.is_file():
        print("nbsrctl: isolated RBAC lab files unavailable", file=sys.stderr)
        return 2
    try:
        return subprocess.run([sys.executable, "-B", str(launcher), path, str(expected_uid)], check=False).returncode
    except OSError:
        print("nbsrctl: operator service unavailable", file=sys.stderr)
        return 2



def _shell_command_help(words: list[str]) -> str | None:
    """Read-only help for the interactive development shell, not live execution."""
    if not 2 <= len(words) <= 3:
        return None
    key = tuple(words[:-1]) if words[-1] == "--help" else tuple(words[1:]) if words[0] == "help" else ()
    entries = {
        ("help",): ("help [COMMAND] or COMMAND --help", "List commands or show detailed help without executing them.", "help lab-resolve"),
        ("quickstart",): ("quickstart", "Create a fresh Windows-only loopback lab with no project selected; requires cached Go dependencies.", "quickstart"),
        ("enroll",): ("enroll", "Register a synthetic device after quickstart, without application access.", "enroll"),
        ("grant",): ("grant", "Issue a separate signed synthetic grant and verify one application request after enrollment.", "grant"),
        ("rehearse-revoke",): ("rehearse-revoke", "Verify the target is revoked and an unaffected stream continues in the isolated rehearsal.", "rehearse-revoke"),
        ("status",): ("status", "Read the recorded quickstart stage; this is not live production health.", "status"),
        ("logs",): ("logs", "Show recorded actions in the current quickstart shell, without raw credentials.", "logs"),
        ("export",): ("export", "Save redacted evidence.json after the required quickstart stages; refuses overwrite.", "export"),
        ("get", "components"): ("get components", "Inspect only the explicitly selected local Docker development project; does not verify authorization readiness.", "get components"),
        ("get", "clients"): ("get clients", "Available inside the nbsr-lab> rehearsal prompt; enter lab first.", "get clients"),
        ("lab",): ("lab", "Start the isolated interactive revocation rehearsal; requires a terminal.", "lab"),
        ("lab-live",): ("lab-live", "Start isolated late enrollment in a fresh interactive terminal without a project or existing quickstart lab.", "lab-live"),
        ("lab-restart",): ("lab-restart [--docker | --signed-start-quic]", "Run the isolated restart rehearsal; choose at most one mode and do not select a project.", "lab-restart --signed-start-quic"),
        ("lab-resolve",): ("lab-resolve [--service NAME.test [--app inventory]]", "Run a local QUIC resolver lab; use only a .test service and no selected project. --app inventory selects the alternate synthetic application.", "lab-resolve --service orders.nbsr.test --app inventory"),
        ("exit",): ("exit", "Leave this development terminal.", "exit"),
    }
    if key not in entries:
        return None
    usage, purpose, example = entries[key]
    return f"Usage: {usage}\nPurpose: {purpose}\nExample: {example}"

def shell(project: str | None) -> int:
    print(f"NBSR local development terminal ({project or 'no project selected'}). Type help for commands.")
    if project is None and _WINDOWS_LAB:
        print("New to NBSR? Type quickstart for the isolated local lab.")
    work = None
    log = []
    try:
        while True:
            command = input("nbsr> ").split()
            detail = _shell_command_help(command)
            if detail is not None:
                print(detail)
            elif command == ["quickstart"]:
                if project:
                    print("Open the terminal without --project for quickstart.", file=sys.stderr)
                elif work:
                    print("A lab is already active in this shell. Use exit before starting another.", file=sys.stderr)
                else:
                    work = _quickstart()
            elif len(command) == 1 and command[0] in (*_GUIDED, "logs"):
                if project:
                    print("Open the terminal without --project for quickstart commands.", file=sys.stderr)
                elif not work:
                    print("Type quickstart first.", file=sys.stderr)
                elif command == ["logs"]:
                    print("\n".join(f"{row['action']}: {row['result']}" for row in log) or "No lab actions recorded.")
                else:
                    action = command[0]
                    result = _guided_action(work, action)
                    row = {"action": action, "result": result}
                    log.append(row)
                    print(result)
                    try:
                        with (work / "operator.jsonl").open("a", encoding="utf-8") as dest:
                            dest.write(json.dumps(row) + "\n")
                    except OSError:
                        print("Could not save the action log. Type logs to view it here.", file=sys.stderr)
            elif command == ["get", "components"]:
                if project:
                    get_components(project)
                else:
                    print("Select a development project with --project to inspect components.", file=sys.stderr)
            elif command == ["lab"]:
                if sys.stdin.isatty():
                    run_lab()
                    print("Lab ended; back at nbsr>. Type lab to start a fresh run.")
                else:
                    print("For redirected input, use nbsrctl lab directly.", file=sys.stderr)
            elif command == ["lab-live"]:
                if project or work:
                    print("Open a fresh terminal without --project for lab-live.", file=sys.stderr)
                elif not sys.stdin.isatty():
                    print("For redirected input, use nbsrctl lab-live directly.", file=sys.stderr)
                else:
                    run_fixture("lab-live")
                    print("Live enrollment lab ended; back at nbsr>.")
            elif command in (["lab-restart"], ["lab-restart", "--docker"], ["lab-restart", "--signed-start-quic"]):
                if project:
                    print("Open the terminal without --project for lab-restart.", file=sys.stderr)
                else:
                    run_fixture(*command)
            elif command[:1] == ["lab-resolve"] and len(command) in (3, 5) and command[1] == "--service":
                if project:
                    print("Open the terminal without --project for lab-resolve.", file=sys.stderr)
                else:
                    try:
                        name = _lab_service_name(command[2])
                        if len(command) == 3:
                            run_named_resolver_lab(name)
                        elif command[3:] == ["--app", "inventory"]:
                            run_named_resolver_lab(name, "inventory")
                        else:
                            print("Use --app inventory or omit --app.", file=sys.stderr)
                    except argparse.ArgumentTypeError as exc:
                        print(exc, file=sys.stderr)
            elif command == ["lab-resolve"]:
                if project:
                    print("Open the terminal without --project for lab-resolve.", file=sys.stderr)
                else:
                    run_resolver_lab()
            elif command == ["get", "clients"]:
                print("get clients works only at nbsr-lab>. Type lab to start a fresh run.")
            elif command == ["help"]:
                print((_GUIDED_HELP if not project else "") + _HELP + "\nDetails: help COMMAND or COMMAND --help")
            elif command == ["exit"]:
                return 0
            elif command:
                print("Unknown command. Type help.", file=sys.stderr)
    except (EOFError, KeyboardInterrupt):
        print()
        return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nbsrctl", allow_abbrev=False, description=__doc__)
    parser.add_argument("--project", help="Exact local development project (nbsr-s7- followed by 12 hex digits).")
    subs = parser.add_subparsers(dest="action", required=True)
    get = subs.add_parser("get", allow_abbrev=False)
    get.add_argument("resource", choices=("components",))
    shell_parser = subs.add_parser("shell", allow_abbrev=False)
    shell_parser.add_argument("--desktop-gateway-binary", help="Explicit signed local gateway executable for one application proof.")
    shell_parser.add_argument("--desktop-control-binary", help="Explicit private, control-only desktop lab executable (not production).")
    shell_parser.add_argument("--lab-profile", help="Explicit private split-host admin lab profile (not production).")
    shell_parser.add_argument("--rbac-policy", help="Explicit private Linux lab UID policy (service mode).")
    shell_parser.add_argument("--operator-socket", help="Connect the local shell to an isolated Linux RBAC service.")
    shell_parser.add_argument("--operator-uid", type=int, help="Independently provisioned service UID for the lab socket.")
    start = subs.add_parser("start", allow_abbrev=False, help="Validate offline or launch an explicitly configured local gateway.")
    start.add_argument("--config", required=True)
    start.add_argument("--profile", choices=("local",), help="Check the explicitly selected one-host loopback profile.")
    start.add_argument("--run-seconds", type=int, choices=range(1, 301), metavar="1-300")
    for flag in _RUNTIME_FLAGS:
        start.add_argument("--" + flag)
    subs.add_parser("lab", allow_abbrev=False)
    subs.add_parser("lab-live", allow_abbrev=False, help="Run the isolated late enrollment fixture.")
    resolver_lab = subs.add_parser("lab-resolve", allow_abbrev=False, help="Run the isolated Windows name-to-application rehearsal.")
    resolver_lab.add_argument("--service", type=_lab_service_name, help="Choose a local .test name for the installed lab proof.")
    resolver_lab.add_argument("--app", choices=("inventory",), help="Choose a separate private lab application.")
    restart = subs.add_parser("lab-restart", allow_abbrev=False)
    modes = restart.add_mutually_exclusive_group()
    modes.add_argument("--docker", action="store_true", help="Run the joined enrollment and restart proof in isolated local Docker.")
    modes.add_argument("--signed-start-quic", action="store_true", help="Run signed startup and QUIC restart in the loopback lab.")
    access = subs.add_parser("lab-access", allow_abbrev=False)
    access.add_argument("step", choices=("enroll", "grant", "rehearse-revoke", "status", "export"))
    access.add_argument("--config", required=True)
    access.add_argument("--session", required=True)
    args = parser.parse_args(argv)
    if args.project and not _PROJECT.fullmatch(args.project):
        parser.error("invalid development project")
    if args.action == "start":
        if args.project:
            parser.error("start preflight does not operate on a selected Docker project")
        supplied = [getattr(args, name.replace("-", "_")) is not None for name in _RUNTIME_FLAGS]
        if any(supplied) or args.run_seconds is not None:
            external = bool(args.authority_exe) and not (args.authority_state or args.authority_key)
            builtin = not args.authority_exe and bool(args.authority_state and args.authority_key)
            if args.profile != "local" or not all(supplied[:len(_RUNTIME_FILES)]) or not (external or builtin):
                parser.error("operational start requires --profile local, all runtime inputs and one authority mode")
            return start_local_runtime(args)
        return start_preflight(args.config, local=args.profile == "local")
    if args.action in {"lab", "lab-live", "lab-access", "lab-restart", "lab-resolve"}:
        if args.project:
            parser.error("the isolated lab does not operate on a selected project")
        if args.action == "lab-resolve":
            if args.app and not args.service:
                parser.error("--app requires --service")
            if args.app:
                return run_named_resolver_lab(args.service, args.app)
            return run_named_resolver_lab(args.service) if args.service else run_resolver_lab()
        if args.action == "lab-live":
            return run_fixture("lab-live")
        if args.action == "lab":
            return run_lab()
        if args.action == "lab-restart":
            flags = ("--docker",) if args.docker else ("--signed-start-quic",) if args.signed_start_quic else ()
            return run_fixture("lab-restart", *flags)
        return run_fixture("lab-access", args.step, "--config", args.config, "--session", args.session)
    if args.action == "shell":
        if args.operator_socket:
            if args.lab_profile or args.desktop_control_binary or args.desktop_gateway_binary or args.rbac_policy or args.project:
                parser.error("operator socket cannot be combined with a profile or project")
            if args.operator_uid is None or not 0 <= args.operator_uid <= 4294967294:
                parser.error("operator socket requires its trusted service UID")
            return run_operator_socket(args.operator_socket, args.operator_uid)
        if args.operator_uid is not None:
            parser.error("--operator-uid requires --operator-socket")
        if args.desktop_gateway_binary and not args.desktop_control_binary:
            parser.error("desktop gateway requires the private desktop control binary")
        if args.desktop_control_binary:
            if args.project or args.lab_profile:
                parser.error("desktop control lab cannot be combined with another lab profile or project")
            if args.desktop_gateway_binary:
                return run_desktop_control(args.desktop_control_binary, args.rbac_policy, args.desktop_gateway_binary)
            return run_desktop_control(args.desktop_control_binary, args.rbac_policy)
        if args.rbac_policy and not args.lab_profile:
            parser.error("RBAC service requires its private lab profile")
        if args.lab_profile:
            if args.project:
                parser.error("isolated admin lab does not operate on a selected project")
            if args.rbac_policy:
                return run_split_admin(args.lab_profile, args.rbac_policy)
            return run_split_admin(args.lab_profile)
        return shell(args.project)
    if not args.project:
        parser.error("get components requires --project")
    return get_components(args.project)


if __name__ == "__main__":
    raise SystemExit(main())
