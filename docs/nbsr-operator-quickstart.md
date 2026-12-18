# NBSR operator quickstart (Windows lab)

Use this walkthrough to enroll a test device, grant access to a synthetic
application, and verify that revoking one client does not interrupt another.
Everything runs locally. This is not a production deployment or a pilot.

## 1. Open the shell

You need Windows x64, Git, Python 3.12-3.14, and Go 1.26.5 or later on PATH.
Do not use an elevated shell. Docker, a remote server, and credentials
are not required. The lab uses TCP loopback port 18761 for its synthetic app.

In PowerShell, clone into a new directory. If you already have a current
checkout of the development branch, open PowerShell at its root instead.

```powershell
git clone --branch codex/nbsr-v3-wp0-wp1 --single-branch https://github.com/petritbahtiri123/name-based-secure-routing.git nbsr-operator-lab
Set-Location -LiteralPath .\nbsr-operator-lab
python --version
go version
```

The lab does not download modules while running. If this is your first run
and the Go modules are not cached, prefetch the pinned dependencies while
online from the repository root:

```powershell
Push-Location -LiteralPath .\client\nbsr-go-client
try {
    go mod download '-modfile=roadmap-join.mod'
    if ($LASTEXITCODE -ne 0) { throw 'Go module download failed' }
} finally {
    Pop-Location
}
```

Then launch the shell from the repository root:

```powershell
python -B -m nbsr.operator_cli shell
```

## 2. Run one command at a time

Wait for the `nbsr>` prompt after each command. If a step fails, stop and
check `status` and `logs` rather than skipping it.

| Command | Expected result |
| --- | --- |
| `quickstart` | Creates a fresh lab workspace and prints where it is. |
| `status` | Reports `NOT_STARTED` in a fresh workspace. |
| `enroll` | Registers a test device. Zero requests reach the app. |
| `grant` | Issues a separate signed test grant. One request reaches the app. |
| `rehearse-revoke` | A's active stream stops and A's retry is denied. B stays on the same stream. |
| `logs` | Lists action outcomes for this shell, not raw packet or gateway logs. |
| `export` | Writes redacted `evidence.json` after all three checks pass. |
| `exit` | Closes the shell. Each completed active check has already stopped its own test processes. |

`rehearse-revoke` uses fresh test grants for the two streams. The earlier
`grant` command's test runtime has already stopped. `status` describes
recorded lab results, not the health of a live deployment.

## 3. Keep the evidence

In the workspace printed by `quickstart`, you will find:

- `operator.jsonl`: action outcomes, including failed steps.
- `evidence.json`: the report to review and share. It excludes private keys,
  raw grants, machine paths, and device hashes. It does not certify a
  deployment or constitute independently signed evidence.

Do not share the whole workspace; it also contains the local enrollment
state. The shell will not overwrite an existing evidence file. For another
run, type `exit`, open the shell again, then use `quickstart`.

If a step fails, note the first failing command and the wording from
`logs`. Confirm the Go module prefetch succeeded and port 18761 is not
already in use. Do not stop someone else's process to free the port.

## Optional: rehearse Resolver → private application

At the same `nbsr>` prompt, without `--project`, type `lab-resolve`.
This separate Windows lab needs Rust/Cargo and the Windows build tools,
pytest and the pinned Python test dependencies, cached Go/Cargo dependencies,
and 8 GiB free on the checkout and temporary-directory drive. No Docker,
admin privileges, downloads, or remote server are used by the command.
It builds local test binaries offline and can take a few minutes.

A passing run reports `"passed": true` and `"cleanup_confirmed": true`.
The Go client requests the live binding, uses a signed test grant and
reaches the demo application once over QUIC. An absent resolver reply
must fail before forwarding. This command is not `nbsrctl start`, does not
alter the earlier Quickstart workspace, and reports `"ready": false` and
`"pilot_authorized": false` even on success. If it fails, report the
`stage` value instead of copying raw logs.

To choose the service name for the **installed-start lab proof** instead,
type `lab-resolve --service orders.nbsr.test` at `nbsr>`. Use a lowercase
DNS name ending in `.test`, not a URL or a real domain. This mode builds
the local Go gateway offline and needs the project's cached Go and Python
test dependencies, but not Rust. It creates the test record and grant for
the selected name, pins the grant to the isolated installation, and runs
the actual local startup. The origin is still a short-lived demo app;
this command does not connect an existing private app or register a domain.

To run a separate private sample application rather than the embedded demo,
type `lab-resolve --service inventory.nbsr.test --app inventory`. The inventory
process binds only to loopback and uses two synthetic items. The proof checks
the JSON bytes and an origin receipt on authorized access, no receipt after
the grant is removed, and shuts down the application and gateway. No existing
application, firewall, or system DNS settings are changed.
