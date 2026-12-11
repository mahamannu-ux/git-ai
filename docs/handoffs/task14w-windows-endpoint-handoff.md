# Task14w Windows Endpoint — development checkpoint

Branch `task/Task14w-windows-endpoint-gitai`, base fork main `2610ca57c`.
**parked 2026-12-11: no Windows machine**

Pilot instruction: `20261211-2115_Task14w_park.md` (December 11, 21:15 IST).
This supersedes the earlier resume-development instruction. The pilot proceeds
on macOS first. The three prior scope/artifact/invitation approvals still stand
for resumption. This checkpoint is **parked, not ready for PR or merge**.
The founder is authorized to commit and push this checkpoint only; no PR.
Resume only when the founder explicitly says the Windows machine is in hand.

## At a glance

| Item | Status |
|---|---|
| Verified local Windows installer and private handoff runner | 🟡 Implemented in owned files; Windows execution not tested |
| Signed digest carried from retained release manifest into installer interface | 🟡 Implemented; existing signature/authorization checks unchanged |
| Windows private staging and replace-existing behavior | 🟡 Implemented; native ACL/replace proof pending |
| Honest daemon HandedOff state | 🟡 Approved December 11 and integrated; new retained-copy/outcome regression passes on Rust 1.93.0 |
| Local updater/fleet checks | ✅ 55 updater + 45 fleet unit tests; native claims remain separate |
| MDM/package contracts | ✅ Latest pinned run: 21 MDM + 5 package checks passed with C locale |
| Native fixture suite | ⬜ Ten Windows filesystem/ACL/recovery cases plus a Rust-to-PowerShell ACL readback test written, not run |
| Lab helpers | 🟡 Syntax/plan and four mocked safety tests pass; no setup or invitation executed |
| Formatting/lint | ✅ Pinned Rust 1.93.0 full task lint and format:check passed |
| Checkpoint preservation | ⬜ Founder commit/push pending; agent cannot write common Git metadata |
| Independent review/full suite | ⬜ Not run; no PR or merge readiness |
| Session | 🟡 Parked December 11 by Pilot Lead; resume only on founder confirmation of Windows access |

## Implemented interfaces

- `install.ps1 -VerifiedBinaryPath PATH -VerifiedBinarySha256 SHA256
  -WaitForProcessId PID -ManagedResultPath PATH`: new, local-only mode before
  all legacy download/login/profile/hook code. All parameters are required
  together. No execution-policy or SmartScreen/Defender bypass is introduced.
- `Install-VerifiedLocalBinary`: locks source against mutation through hash
  and copy; replacement keeps backups for both GitAI and an existing git shim.
  A partial replacement restores old files. Restoration failure retains backup
  material and is explicitly distinguished from old-version preservation.
- Child waits on the actual parent process handle, then rechecks SHA-256 and
  replaces only existing per-user binaries. It owns daemon restart/recovery.
  Fixed result codes: `ready`, `installed`, `failed_preserved`,
  `failed_restart`, `failed_rollback_required`. Readiness is not success.
- `hand_off_managed_windows_install`: refuses old protocol scripts, creates
  an independently retained copy in a random private staging subdirectory,
  checks its pinned digest and waits for child readiness. `-File` and named
  arguments preserve literal paths; no path is evaluated as shell source.
- Windows staging uses create-new temporary files and the existing fleet
  atomic-replace helper. Whole protected directory DACL is set atomically to
  the current numeric user SID plus SYSTEM; reparse ancestors are refused.
  SID parsing ignores account-name OEM encoding. Unix staging is unchanged.
- `BundleInstall::run_installer` receives the independently pinned binary
  digest and returns Installed or HandedOff. The production Windows branch now
  calls the acknowledged private-copy runner. The daemon logs completion
  pending and exits without starting an old daemon. Unix installation remains
  synchronous, with its existing restart behavior.
- Receipt-write failure after a healthy new daemon restart is separate (child
  exit 2, receipt unavailable/pending). It must never trigger rollback of the
  now-running binary or create a mixed binary/shim version. Two additional
  native fixture cases cover this boundary and old-version restart recovery.
  Payload copies are released on success and recoverable failure, so busy-file
  retries do not intentionally retain a binary per attempt; failed restoration
  keeps its recovery material. The real parent handle is acquired before ready.

No dependency, verifier, trust, upload, activation or attribution code changed.
No installed Mac Endpoint, test account, Task9f runtime or soak was touched.

Windows ACL references for review: Microsoft's
[SetNamedSecurityInfoW](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-setnamedsecurityinfow)
and [SECURITY_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/secauthz/security-information).
The implementation supplies a non-null DACL and sets protected inheritance;
it does not use the obsolete SetFileSecurity API. Native readback remains a gate.

## Reuse / port from

No external port. Existing fleet signature/manifest/binary verification,
atomic Windows replacement, post-shutdown staging and cleanup are reused.
The existing file ACL helper is username-based and does not replace an entire
protected directory DACL, so this Windows-only boundary uses the OS security
API directly without widening the shared helper or Cargo dependencies.
The existing legacy Windows interactive updater remains unchanged.

## Founder-approved decisions

Pilot reply `20261209-0004_Task14w_decision-needed-startup_reply.md`:
separate persistent Intel lab, JWT auth, API-only Cloudflare tunnel, unsigned
GitAI-only MSI, manual update/rollback in every case, native build fallback if
hosted CI is unavailable. Founder pasted PO approval of constraints 1–5 plus
private staging and `-File` named path/digest arguments. Task20 Lead reviews
managed update/upgrade/installer changes before merge. Intune is n/a; Windows
Numbat and per-agent E20 claims remain separate.

## Approved scope extensions and timing

The Windows process itself retains its executable lock after daemon threads
stop. Waiting synchronously for that lock from a child would deadlock.
The Pilot Lead approved the concrete outcome/dispatch patch in
`20261210_Task14w_handoff-state-scope_reply.md` on December 11. It is applied:
HandedOff is distinct from Installed and the two bounded daemon matches neither
claim success nor restart an old daemon after handoff. No additional shared
code was changed. The new fake-installer test verifies actual retained files,
original staging cleanup, unchanged authorization bytes and retry idempotency.

The same reply approves mixed release provenance: N-1 MSI/binary may be main,
but BOTH managed manifests pin the new protocol-capable installer. Synthetic
prerelease publication remains exact-tag and founder-preview/approval first.
One invitation is approved for `manish+t14wadmin@trackai.win`, with the tenant
created only in `trackai_task14w_lab`. The helper has a fixed address/domain,
explicit database guard, one-command secret environment and non-retry marker.
No release or invitation has been published/sent and the API runtime never
receives a service-role key.

Founder update December 11: Windows will take another 7–10 days, roughly
December 18–21. The old December 14 native cutoff is unattainable and the
December 20 end is not assumed for a replacement rental. Native claims and
live gates stay pending; the actual access date/rental term will determine the
sittings. This thread remains Task14w; Task8e1 is independent. Ports 3000/3001
are never selected by the prepared API helper.

## Known limitations

- Native Windows compilation, PowerShell parsing/execution, private ACLs,
  parent handoff, result receipt, actual rollback/restart and DPAPI are unproved.
- The old main release's install.ps1 lacks the new protocol. A managed rollback
  manifest must pin a protocol-capable script with explicit source provenance;
  it must not silently use the old script or download through a mutable URL.
- Pinned Rust 1.93.0 full lint and formatting pass. The previous host
  Homebrew 1.97.1 attempt had 11 findings exclusively in unchanged baseline
  code; no unrelated baseline file was edited. Native Windows compilation
  and the founder's complete Cargo gate remain pending.
- Current sandbox denies GitAI common `.git` index/commit writes and pilot
  mailbox writes. Source changes and notes remain in the authorized worktree.
- The lab Docker image, persistent volume, isolated source snapshot, migrations,
  API, tunnel, tenant, keys and signing have not been provisioned by this session.
- No TrackAI tracker row or native support claim is promoted. Lead may update
  own rows after actual results; no separate TrackAI source branch is needed.

## Test coverage

Default features and offline dependencies. Historical December 10 checks used
host Rust 1.97.1. December 11 gates select the pinned 1.93.0 compiler explicitly:
`TASK14W_RUST_ROOT=$(rustup run 1.93.0 rustc --print sysroot)`, then prepend
`$TASK14W_RUST_ROOT/bin` to PATH before `task`. Running `rustup run 1.93.0 task`
alone still selected the Homebrew Cargo on this machine; the diagnostic helper
verified the corrected cargo/rustc pair before final gates.

- Latest pinned `task test CARGO_TEST_ARGS="--offline --lib"
  TEST_FILTER=commands::upgrade:: TEST_THREADS=4`: 55 passed, including four
  new tests for protocol compatibility, changed/empty bytes, literal argument
  preservation and OEM/non-ASCII account-name independence. Initial new tests
  failed with missing helpers before implementation.
- Latest `rustup run 1.93.0 cargo test --offline --lib fleet::`: 45 passed,
  including the new acknowledged-copy survival / honest outcome test. Fake installer asserts the
  supplied digest matches the staged binary; existing equal-version, tamper,
  revoked/superseded authorization, binding, LKG and signed vectors pass.
- Latest pinned `task test CARGO_TEST_ARGS="--offline --test mdm_scripts
  --test packaging_contract --test task14w_windows_installer" TEST_THREADS=4`:
  21 MDM + 5 package tests passed. Native wrapper ran 0 tests on macOS, and is
  not counted as a Windows pass. The December 10 inherited-locale attempt had
  one unchanged shasum fixture failure; C locale is selected for the final run.
- `task lint` (all targets, -D warnings) and `task format:check`: passed on
  explicitly selected Cargo + rustc 1.93.0. The full test suite was not run.
- Native tests are `tests/task14w_windows_installer.rs` and
  `tests/windows_managed_installer.ps1`: ten isolated filesystem/ACL/recovery cases;
  no installed GitAI execution or real user home is used by these fixtures.
  One OS replacement failure and one restoration failure are deliberately
  injected; other file, digest, lock, backup and ACL operations are real.
  The two recovery/receipt cases also mock only the parent process wait and
  daemon command; they do not execute any GitAI binary. A Windows-only Rust
  unit test separately creates the production protected DACL and asks the
  real PowerShell ACL guard to read it back.
- `python3 target/task14w-lab/test-lab-safety.py`: 4 passed, with all
  database/HTTP/email calls mocked. Non-lab database URLs and changed auth
  projects are refused before a command; only one fixed invitation receives
  the key; ambiguous outcomes cannot automatically resend. No secrets printed.
- Touched Rust formatting, `git diff --check`, Python syntax/plan and JavaScript
  syntax pass. No portable result is described as a native Windows pass.

## Integration test impact

| ID | Required evidence | Gating | Status |
|---|---|---|---|
| IT-T9-04 | Hosted x64 MSI build/install/uninstall | Hosted Windows floor | ⬜ No runs listed; dispatch availability not established |
| IT-T9-05 | Full native lifecycle in conformance runbook | Native Windows support claim | ⬜ Rental access pending |
| IT-T9-06 | Intune/Entra managed deployment | Intune claim | n/a |
| IT-M9-01 Windows | Real signed managed N/N-1 cycle with independent installed digest/result | Managed-update claim | 🟡 Wiring integrated; artifacts/native run pending |

No new IT ID. ~~**FOUNDER (blocking honest wiring):** return the Lead's
scope reply.~~ Approved December 11 and applied. **FOUNDER (blocking checkpoint
preservation):** commit and push only the explicit paths below on
`task/Task14w-windows-endpoint-gitai`, with message
`Task14w: development checkpoint (parked, not ready)`. Do not open a PR.
Native validation, the full Cargo gate and independent Task20 review remain
unpassed. No native support row is promoted. No further testing or development
is requested while parked.

## Checkpoint commit — exact paths

Every changed/new source or document belongs in this checkpoint:

```text
install.ps1
src/commands/daemon.rs
src/commands/upgrade.rs
src/daemon.rs
src/fleet/managed_update.rs
tests/task14w_windows_installer.rs
tests/windows_managed_installer.ps1
docs/task14w-windows-conformance.md
docs/handoffs/task14w-windows-endpoint-handoff.md
docs/handoffs/task14w-proposed-handoff-wiring.patch
```

The old `docs/task14w-windows-endpoint-handoff.md` was an untracked draft;
it has been moved here, not duplicated. Do not stage that old path. No file
under `target/` belongs in the commit. The proposed incremental patch is copied
byte-for-byte to the listed handoff path; it is historical and **already applied**
to the working sources, not a standalone patch against main. Do not apply it again.

## Integration notes / resume point

Main runbook: `docs/task14w-windows-conformance.md`. The checkpoint preserves
production code, native fixture source, the runbook, this handoff and the
historical approved wiring patch. Operational lab helpers remain ignored under
`target/task14w-lab/` per the Lead's exclusion; they are not guaranteed by the
checkpoint commit. Recreate/review them on resumption if absent. No live lab,
release publication, invitation, credential, tenant, database or tunnel was
created by this session, so there is no live runtime to stop or transfer.

On founder confirmation that Windows is in hand: inspect current main and this
checkpoint, resolve any shared-code changes, obtain Task20 review, run the
remaining full/native gates and record exact artifact identities. The one
approved invitation still requires its guarded local-only database target and
one-command secret input; synthetic prerelease publication still requires a
concrete founder preview/approval. Never select ports 3000/3001. Standard tests
must not run an installer against the founder's normal account. Existing cleanup
removes the complete pending staging tree, including private handoff copies and
results; ready is never recorded as installation success.

## Effort

Estimate: about 0.35× T6. Active development actual is still open; native gates,
review and integration are outstanding. This is a continuation checkpoint,
not Task14w completion. No fabricated final time/token/cost total is recorded.
