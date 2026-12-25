# P0 artifact licensing and release evidence

Baseline source: `4bf2996f5d837507be4671196331c18a0a2aafeb`. This matrix records the initial public-source inventory, not legal clearance or certification. Apache-2.0 license terms are unchanged. Requirements apply to the actual distributed bytes, including applicable third-party license texts, attribution and source-access obligations.

## Status and gates

| Surface | Existing source evidence | P0 candidate / outstanding verification |
| --- | --- | --- |
| Desktop client (Windows amd64, single/multi) | `scripts/lab/package_desktop_lab.py` takes a verified PE worker and allowlisted Python scripts | Project LICENSE exact-byte + manifest verification on synthetic PE fixtures. Actual worker dependency inventory and real release ZIP verification **BLOCKED** pending reviewed worker provenance. |
| Desktop client (Linux amd64, single/multi) | Same packager, verified ELF worker | Project LICENSE verified on synthetic ELF fixtures; actual worker dependency inventory and real release ZIP verification **BLOCKED**. |
| Desktop admin (Linux amd64, single/multi) | Same packager + operator CLI and role-specific shell | Project LICENSE verified on synthetic ELF fixtures; exact worker dependency inventory and real release ZIP verification **BLOCKED**. |
| Source release ZIP | `scripts/package_release.py` extracts exact Git ref, inventories and verifies staged ZIP | Require nonempty project LICENSE before staging; source ZIP verification tests are synthetic. Inventory every vendored/copied subtree, relevant upstream notices and source obligation before commercial distribution. Actual release **NOT RUN**. |
| Python wheel/sdist | `pyproject.toml`, setuptools pin, constraints files | Build and examine exact package metadata and license file contents in future authorized isolated build; source archive gate alone is insufficient. **NOT RUN**. |
| Root OCI image | `Dockerfile`: pinned Python Debian base, `constraints/runtime.txt`, code copied and installed | Explicit project LICENSE copy in candidate; Docker recipe assertion only. Inspect exact final image by digest, base-layer packages, Python wheels and native components before distribution. **NOT RUN**. |
| ISP PoC OCI runtime/adapter, single-instance, demo lab | `deploy/isp-federation-poc/Dockerfile`, `deploy/single-instance/Dockerfile`, `tools/demo-lab/container/Dockerfile` | Distinguish synthetic/internal use from actual distribution. Inventory each final image and copied Go/Rust binaries, native libs and Python distributions separately. **BLOCKED** for commercial use. |
| Historical benchmark vendor sources and evidence | `benchmarks/connected16k`, `benchmarks/connected22k`, `benchmarks/stability28` | Preserve measured snapshots and hashes. Quinn/quinn-proto/quinn-udp vendored manifests declare MIT OR Apache-2.0; stability28 inventory retains both license files for each crate in each role. Document the selected license basis and modification provenance outside frozen evidence; inspect archive contents and relevant upstream notices before subsequent external distribution. |

The existing desktop/release tests retain their CI selections in `scripts/ci/check.py`. Tests that use synthetic ELF/PE headers or mocked Git extraction are not actual worker attestation or packaged application validation. Dockerfile static assertions are not image build or image inspection evidence.

## Dependency discovery scope

- Rust: `crates/nbsr-transport/Cargo.lock` has 131 records; `crates/nbsr-connector-stage3/Cargo.lock` is separate. Four further Cargo.lock files reside in benchmark/vendor snapshots. Resolve exact target and enabled features for each compiled binary; lockfiles alone do not identify runtime contents. Inspect native crypto and optional SQLite components when actually included.
- Go modules: `client/nbsr-go-client`, `client/nbsr-go-client/demo`, `interop/nbsr-go-peer`, `verifiers/federation-go`, `deploy/isp-federation-poc/adapter`, `tools/demo-lab/fixturegen`. Inspect exact worker build metadata and Go toolchain/standard library notices. Module manifests and go.sum are not license inventories.
- Python: 24 exact pins in `constraints/runtime.txt`; dev pins separately; `deploy/isp-federation-poc/requirements.lock` is separate. The pinned certifi 2026.7.22 upstream release declares MPL-2.0 (https://pypi.org/project/certifi/2026.7.22/). Verify applicable covered files and source availability rather than assuming all NBSR is MPL-covered. Inspect actual wheel/native library licenses and OS files.
- OCI: distinguish base image/OS layers actually redistributed, dependencies downloaded by customers independently, and optional companion images from the original publisher. Build-only components must not be confused with shipped components.

## Commercial distribution approval checklist

Commercial external distribution remains **NO-GO** unless all checks below are satisfied; existing internal synthetic laboratory packaging/testing can continue. This is a release decision gate, not a claim that the current lab build commands already enforce all legal obligations.

1. For each artifact, bind exact build source commit plus candidate patch (if applicable), toolchain, target/features, dependency versions and artifact SHA-256. For OCI include exact image digest and layers. Preserve the original inventory evidence.
2. Generate a target-specific SPDX or CycloneDX SBOM from reviewed resolved dependencies and actual artifact contents. Reconcile static/dynamic native components, vendored/copied source, toolchain libraries and base OS. Do not use a lockfile alone as the SBOM.
3. Record each component's exact license expression and the actual license text at its source/package revision. Include applicable upstream copyright/attribution and NOTICE content in the distribution. Resolve dual-license choices explicitly. Do not create placeholder NOTICE files or make undocumented copyright assignments.
4. Separately satisfy source access and other redistribution obligations where applicable (e.g., MPL-covered files). An SBOM alone is not compliance. Unknown licenses, incomplete inventories or unresolved obligations are release blockers.
5. Include the project LICENSE and required third-party material before writing the artifact manifest. Verify package contents/hashes, inspect the final OCI image or wheel, and test missing or invalid evidence rejection in a separate release gate. Retain the reviewed evidence against the exact artifact digest; no stale report reuse.
6. Require authorized technical and legal review of unresolved terms, contribution rights and external distribution model before promotion. Keep confidential provenance/contract records private. Never infer pilot or production authorization from license checks.

Official references: https://www.apache.org/licenses/LICENSE-2.0.html ; https://www.mozilla.org/en-US/MPL/2.0/ ; https://developercertificate.org/ .

## Bounded offline evidence follow-up (P0 v2)

The matching source cache can support legal review, but cannot determine which components ship in a current artifact. No dependency packages were downloaded or installed and no artifact was executed.

- All 14 unique non-go.mod checksum entries from the available project Go module sums were recomputed using the Go directory hash algorithm; all matched cached module ZIP contents. License and PATENTS/NOTICE candidate text hashes were recorded. This includes test/development modules, not only runtime dependencies.
- The union of both primary Rust lockfiles has 138 distinct external registry records and two local project records. All 138 external crate archive SHA-256s matched their lock records. Metadata and candidate notice hashes were recorded. Two exact crates (`asn1-rs-impl` 0.2.0 and `r-efi` 6.0.0) had no detected license candidate file under the conservative name scan and need review. Crate-declared expressions are not automatically approved conclusions. This inventory is not a feature/target-specific resolved graph.
- On the existing Windows Python installation, 19 of 24 runtime pins matched, four differed and one was absent. Dev: 28 of 33 matched, four differed, one absent. ISP lock: 14 of 29 matched, 14 differed, one absent. For matching versions, candidate texts and their installed RECORD hashes were examined; the Linux wheels/OCI image are not established by Windows metadata. The pinned certifi version did not match this installation.
- Read-only historical ZIP inspection found three older multi-client packages with matched worker manifest SHA-256 and no project LICENSE. Embedded Go buildinfo identifies the test worker and platform/toolchain, but contains no dependency rows; this is **unknown closure**, not zero dependencies. Separate historical executable buildinfo contains exact module versions/checksums, but its recorded source revision differs from the current baseline and reports modified source. Those observations cannot establish current artifact provenance. The incomplete artifact-specific SBOM drafts are separate local evidence, not releasable SBOMs.
- No actual final OCI image or layer closure was inspected. Dockerfile pins/recipe evidence and Windows Python metadata are not image evidence.

Exact checksum-matched license candidate texts were preserved for local review by content SHA-256. Do not put all cache notices into an artifact indiscriminately. Choose the relevant component/version and applicable license basis after reconciling actual artifact contents, native/OS/toolchain code and any nested source or notice obligations.

## Optional commercial ZIP preflight (draft)

`python -B scripts/licensing/check_commercial_zip.py ARTIFACT.zip SBOM.json REVIEW.json EXPECTED_REVIEW_SHA256`

This separate fail-closed command is **not** inserted into routine lab CI and cannot publish an artifact. It accepts a flat CycloneDX 1.6 inventory with complete assembly composition bound to the exact ZIP SHA-256; a separately approved review digest supplied by the authorized reviewer; and one reviewed license expression per component matching the SPDX expression in the SBOM. The review JSON requires schema `nbsr-commercial-zip-review-v1`, a 40-character source commit, artifact and SBOM SHA-256, review reference, explicitly true distribution/full-inventory approvals, and a flat component list keyed by `bom_ref`. Each component requires `license_expression`, a nonempty `license_files` mapping of archive member path to SHA-256, `notice_status` (`not-required` or `included`) with `notice_files`, and `source_access_status` (`not-required` or `provided`) with `source_access_files`. The ZIP must contain the exact project LICENSE. When the status requires notice/source-access evidence, a matching archive file is mandatory. Nested inventory, incomplete or unreviewed components, unknown dependencies, unsafe/duplicate archive paths and invalid evidence block the command.

The preflight does not verify legal authority of a reviewer, all SPDX grammar or actual module completeness independently. The review pin must come from a trusted approval process, independently of the candidate. A synthetic positive test demonstrates structural consistency only. A successful preflight cannot replace actual inspection and legal review; the current project has no approved review receipt. OCI, wheel/sdist and non-ZIP artifacts need separate artifact-appropriate controls. Historical SBOM drafts remain deliberately incomplete and must not be used as approval evidence.


## Integrated protected lab package evidence (25 December 2026)

The integration adds the exact project LICENSE to all packaged roles and requires it in the pinned archive inventory and manifest. Commissioned install retains verified LICENSE and README beside each independently pinned worker. Older archives that lack LICENSE must use their historically matching verifier; the integrated verifier does not silently accept a missing file. Held-client package behavior remains unchanged.

- Local integrated regressions: 91 passed, 6 expected platform-specific skips; native Linux package and control tests: 25 passed, 2 expected platform skips, 8 subtests. Native Windows fresh package extraction verified exact archived file bytes, worker and LICENSE; existing exact V6 native execution evidence remains separately scoped.
- Five Linux role archives rebuilt from separately pinned, unchanged historical workers: source, gateway, pair, independent, held-client. Each archive and extracted LICENSE was verified. Their actual embedded Go module/H1 inventory matches four previously verified distinct modules; direct ELF dependency libc.so.6 is host-provided, not shipped in these ZIPs. These artifacts are still lab-only and not a clean final release rebuild.
- The commercial ZIP gate's regression tests are explicitly selected by the existing python-core CI. Real commercial distribution remains NO-GO until an approved exact-artifact runtime SBOM, applicable third-party notices/source obligations, and distribution review pins exist. License candidate texts were independently checked and retained separately; no legal conclusion or release authorization follows.
- Virtual X11 tools were extracted solely for the controlled lab; they are not bundled with any product ZIP.

Both directions of the real protected application headless proof against the reverified licensed package installation passed (117.97 s / 120.15 s). All 85 local CI selector checks passed with the required existing vector fixture directories materialized. The candidate evidence is tied to the preserved historical worker hashes; hosted CI and fresh final build are separate gates.
