# Task8e2b — self-enroll the Endpoint

Branch: `task/Task8e2b-machine-enroll-gitai`. Review base: fork `origin/main`
`2610ca57c` (`mahamannu-ux/git-ai`), never upstream.

TrackAI checkpoint: **`b2cdf689e933c0731c4c4cd48a587a997dd04efc`**,
Task8e2a's review-fixes checkpoint. Read its delivery-policy README, populated,
empty and problem examples, and its handoff. Exact synthetic response examples
are copied into this session's own test fixtures with that provenance.

## At a glance

| Work | State |
|---|---|
| CLI, in-process credential installation, local bootstrap construction | 🟡 implemented; agent gates below |
| Stable owner-only installation ID; safe output; strict closed response parsing | 🟡 implemented; unit coverage |
| Empty enrollment; grant refresh; managed bootstrap protection; key replacement | 🟡 implemented; unit coverage |
| IT-T8e2b-01 test-account helper and founder commands | 🟡 prepared; ⬜ native live run |
| Pilot lead and PO independent review | ⬜ pending; blocking review approval |
| Push/PR/merge | n/a until review; no merge authorized |

## Implemented interfaces

`git-ai enroll --server <https URL> [--name <display name>] [--no-browser]
[--replace]` works without a running daemon. Release requires HTTPS; debug also
allows loopback HTTP. Server URLs reject credentials, query and fragment.
HTTP redirects are disabled for both enrollment and authenticated policy fetches.
The browser uses only the human approval URL; no device code or credential enters
subprocess argv. macOS and Linux reuse the existing browser opener. Windows keeps
the printed approval URL for manual opening; Windows packaging is unchanged.

Poll every five seconds; each `slow_down` adds five seconds. Pending, network,
429 and 503 responses retry within the ten-minute budget. Terminal denial and
expiry stop. The one-time credential goes directly through `install_credential`
and its existing native Keychain/zeroizing credential implementation. Storage
failure prints the exact revoke-and-re-enroll recovery instruction. No credential
storage format or native backend changed. A previously owned enrollment's old
key is deleted only after the new key is stored. Policy fetch retries temporary
failures and honours integer `Retry-After`, including during initial enrollment.

The closed delivery response supplies only tenant/machine identity and granted
repositories. The bootstrap uses the **local normalized server and locally parsed
credential key ID**, then passes through the same closed bootstrap validator as
`fleet bootstrap install`, including the repository-ID count check. Empty is
valid. The enrollment machine ID is included in the existing optional bootstrap
`machine_id` field; no delivery-document field was added.

State beside the configured delivery policy:

| File | Meaning |
|---|---|
| `enrollment-installation-id.json` in its parent directory | Stable per-installation UUID, reused; owner-only; never printed. This is D2's explicit storage exception to D1. |
| `<policy filename>.enrollment.json` | Enrollment ownership, local server/key ID, tenant/machine, advisory cadence and exact bootstrap digest; contains no credential. It preserves refresh context even with zero repositories. |
| `<policy filename>.enrollment.lock` | Existing cross-platform `LockFile` primitive; serializes enroll, refresh and CLI managed bootstrap installation. |

A bootstrap with no valid matching ownership marker is managed. Enrollment
refuses it unless `--replace` is supplied. `fleet bootstrap install` clears the
marker, including on a byte-identical managed takeover. Direct MDM changes are
detected by the digest; refresh rechecks ownership after its network request.

Refresh runs in the existing blocking telemetry worker, before loading delivery
runtime so a zero-repository policy can acquire its first grant. No Git spawn,
commit or checkpoint handler was added. The advisory is clamped to 15 minutes–24
hours. Failed requests retain the file and credential, with a 15-minute backoff
or a longer `Retry-After`; neither legacy authentication bodies nor problem
bodies are deserialized on those failures. Refresh never accepts an identity or
server/key change. It rewrites the policy only when its repository bindings
change. Refresh scheduling uses elapsed durations so very large `Retry-After`
values cannot overflow an Instant and trigger immediate retries.

Small integration changes: CLI dispatch/help and daemon exemption; reuse of the
browser opener; exposing the existing policy-path environment name internally;
bootstrap installation honours that same path override and takes the ownership
lock. The existing secure-transport helper also recognizes bracketed IPv6
loopback as returned by `url::Url`.

## Ported from

Behavioural source: TrackAI `docs/ops/task14h_enroll_mac.sh` (Pilot lead,
2026-12-12), read in the Task9f3 evidence checkout. Its user-code flow and
never-print/never-file credential rules are retained. Unlike the stand-in, this
command persists the installation ID, needs no tenant/repository arguments,
never pipes a credential through a subprocess, and discovers grants through the
Task8e2a checkpoint above. Reused GitAI helpers: `install_credential`, existing
bootstrap validation, `atomic_write_json`, `LockFile`, `normalize_repo_url`, UUID
generation, HTTP agent/TLS configuration and browser opening.

## Tests and review

- TDD checkpoint `0210ab5e3` committed the initial eight specifications before
  implementation. The initial `task test` failed on missing types/functions.
- Final pinned Rust 1.93: `task fmt`, `task lint` and `git diff --check` pass.
  The full `task test` reached **2458 passed, 19 failed, 1 ignored** in the library
  suite: 18 failures are sandbox-denied TCP listeners and one is denied GitHub
  DNS. All 17 Task8e2b tests then present passed. Integration did not run after
  that library failure; this is not a green full-suite result.
- After adding API-key header debug redaction, `task test TEST_FILTER=enroll`
  passed all **20 filtered library cases (18 Task8e2b + 2 existing security)**.
  Its integration phase hit crates.io DNS denial in the harness's automatic
  binary build. The scoped retry built the debug test-support binary from the
  local cache and used the existing `GIT_AI_TEST_BINARY_PATH` override.
- The two `TestRepo` CLI cases now use the existing `NoDaemon` fixture: they
  must prove these commands work without starting a background service. Both
  pass under `task test TEST_FILTER=enroll_commands`. No daemon guard was
  disabled and no installed Endpoint was operated.
- `python3 -m py_compile scripts/lab/task8e2b/live.py` passes. Its OS-account
  guard was verified to refuse this normal-account session before any lab setup
  or Endpoint operation. Its native live actions have not been executed.
- Read-only self-review covered the shared-file diff, response parsing, retry
  timing, secret handling, ownership takeover and credential rotation. Independent
  review remains with the Pilot lead; mark native credential handling for PO.

Tests use an injected transport, clock and memory credential store; they do not
claim native Keychain or real server verification. Unit coverage includes every
poll error, timeout, slow-down timing, transient failures, rate-limit delays,
closed/nested parsing, exact checkpoint examples, URL/deduplication/cap guards,
empty bootstrap, local destination/key construction, captured output and file
secret scans, installation-ID reuse/permissions, managed refusal/takeover,
no-change refresh, error-shape tolerance, identity/destination mismatch, in-flight
MDM takeover, storage recovery and old-key deletion. Two `TestRepo` CLI tests
cover dispatch, safe argument refusal and managed refusal before a device flow.

## Integration test impact

**IT-T8e2b-01 — ⬜ founder native pending; blocking: live acceptance.**
Exact prerequisites and founder commands:
[`scripts/lab/task8e2b/README.md`](../../scripts/lab/task8e2b/README.md).

The helper refuses any account except macOS `trackaimdmtest`. It operates a
separate lab home, config, runtime sockets and SQLite files, proves its spawned
daemon's metrics DB with `lsof`, then checks empty enrollment, background grant,
a new delivered committed metric, a new refused HTTP-401 upload and exact file
retention. It never installs the binary or operates the account's installed
Endpoint. The Pilot lead must supply the local synthetic stack, real frontend
approval, administrator grant/revocation and a matching server receipt. Database
setup stays through TrackAI `scripts/it-db.sh`. The refresh step can take about
one hour; there is no short-cadence debug bypass.

**FOUNDER:** blocking review approval: relay the session review request to the
Pilot lead and PO. **FOUNDER:** blocking live acceptance: run the linked sequence
in the test account with the lead's synthetic local stack. No live result is
claimed here. **LEAD:** register IT-T8e2b-01 and the Task8e2b status in TrackAI's
status board; this GitAI-only session does not modify another TrackAI checkout.

## Deviations and limitations

- The sibling marker preserves the closed delivery-policy format. An interrupted
  two-file policy/marker write fails closed: the bootstrap is treated as managed
  until explicitly replaced. Re-enroll with `--replace` after resolving the
  interrupted state; never infer ownership from repository contents.
- CLI installers coordinate through an advisory lock; external MDM writers
  should install through `git-ai fleet bootstrap install`. Digest rechecks detect
  external replacements during the network request, but an uncoordinated writer
  cannot participate in an atomic multi-writer filesystem transaction.
- Full-suite socket/DNS checks must be rerun in the founder's terminal; sandbox
  denials are not waived or relabelled as product passes. Initial Rust 1.97 lint
  also reported 11 errors in unchanged code; explicitly placing the installed
  Rust 1.93 tools first on PATH resolves those without unrelated source edits.
- The existing bounded bootstrap installer and enrollment HTTP response reader
  cap documents at 256 KiB; oversized data fails closed, even below 500 entries.
- `fleet cleanup` is a Task9 surface and was not expanded. Its discovery reads
  repository bootstrap entries; an enrollment with **zero** repositories keeps
  its key ID in this marker. The Lead should coordinate discovery/removal of the
  new sidecars and that empty-enrollment key before claiming complete uninstall
  cleanup. No automatic deletion on 401/403 is introduced.
- Initial fetch/storage errors after one-time collection require revoke and
  re-enroll; the server cannot replay a collected credential. Native Keychain
  prompts/permissions remain a founder live check.
- The working directory is a local shared clone with independent Git metadata,
  created at the requested workspace path because linked-worktree registration
  tried to write outside the sandbox. Origin is the fork; its main checkout was
  not modified. No installation, live Endpoint operation or Windows packaging
  change was performed.

## Effort

Estimate: about 0.13× T6, no split. Actual: about 0.15× T6 including contract
availability recovery, security edge cases, toolchain selection and isolated
founder-run preparation. Native live verification and independent review remain
separate gates.
