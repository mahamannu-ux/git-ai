# Task14w Windows x64 conformance

**parked 2026-12-11: no Windows machine.** Pilot Lead instruction
`20261211-2115_Task14w_park.md`: no further development or live work until
the founder confirms the machine is in hand. Checkpoint:
[task14w-windows-endpoint-handoff.md](handoffs/task14w-windows-endpoint-handoff.md).

This session tests the existing unsigned GitAI-only Windows MSI. It does not
package Numbat, enable Intune, establish Windows security monitoring, or imply
an E20 per-agent pass. OS signing remains deferred. SmartScreen and Defender
observations must be recorded without bypassing or suppressing their decisions.

## Source and artifact identity

Base fork main: `2610ca57c` (PR #31, Task9f4a plus reviewed package preparation).
Branch: `task/Task14w-windows-endpoint-gitai`. Hosted build success is pending:
listing an empty Actions run list proves neither availability nor blocking.

Use existing `release.yml`, `dry_run=true`, `release_production=false` from
approved refs. Record exact source SHA, workflow run ID, binary/MSI SHA-256,
architecture and version. A native build on the rental is the pre-approved
fallback; it does not pass IT-T9-04. The existing hosted floor uses Rust 1.93.0
and the packager installs WiX 7.0.0 plus Util extension 7.0.0. There is no
`rust-toolchain.toml` in this checkout; use the workflow's explicit version.

N-1 MSI/binary is main; N uses a distinct lab-only version on the session
branch, reverted before the PR. Compare actual installed bytes and MSI receipts,
not equal debug version strings. Both managed release manifests need a
protocol-capable, manifest-pinned `install.ps1`. An older script without the
`verified-local-v1` marker must fail closed. Manual MSI rollback remains a
separate required baseline even when managed update succeeds.

Dry-run Actions artifacts cannot be fetched from the exact-tag GitHub Releases
URLs pinned by managed update. Synthetic prerelease publication needs a
concrete founder preview/approval before any publication; it is not authorized
by dry-run CI. Never relax the exact-tag/manifest/binary checks to use a tunnel
or mutable download for this test.

## Prepared helpers

Operational helpers live in ignored `target/task14w-lab/` in this worktree:

- `windows-preflight.ps1`: read-only OS/build/tool availability and path-shape
  check. Emits no user name, host name, token, key or raw machine ID.
- `lab.py plan`: read-only preview. `start` explicitly confirms one dedicated
  persistent Docker lab, snapshots clean TrackAI main under its own target,
  derives its encryption key from a hidden lab passphrase, applies normal
  migrations and serves actual API routes on a free high loopback port. Database and
  API are separate from all Task9f/Company A/soak runtimes. No secret is saved.
- `serve.mjs`: production `createApp()` with loopback binding and real JWT /
  machine middleware. No test auth seam, weakened verifier or new API code.
- `lab.py onboard-dry-run`: existing onboarding command, no email or row writes.
- `lab.py onboard-apply`: exactly the approved lab-admin invitation, after the
  same dry run, typed confirmation and a loopback/port/database guard. The
  service-role key is present only in this one child command's environment;
  runtime server startup does not inherit it. An ambiguous attempt is recorded
  before the call and cannot automatically retry. Four safety tests mock all
  external calls and prove these guards. No invitation has been sent.

These helpers have not provisioned a container, database, server, tenant or
tunnel. Syntax and plan checks are development evidence only. No helper
removes a volume or offboards a machine. Cloudflare must expose only this lab
API port during sittings, with the API's actual auth left in place.

Pilot approval on December 11 permits exactly one invitation for
`manish+t14wadmin@trackai.win` and the `trackai.win` tenant in the local lab
only. The live database also has that domain; it must never be the apply target.
The helper prints the database host's first label and requires the exact named
loopback database and its owned container port before even running the dry run.
The founder supplies SUPABASE_SECRET_KEY with a hidden `read -rs` for this one
command; it is not saved. There are no provider or Supabase setting changes.
The initially selected public auth-project URL is pinned in local non-secret
metadata and a later project switch is refused before secret use.

## Founder-native gates (not run)

Run one sitting at a time after Windows and the Lead's decisions are ready.
A standard, disposable interactive Windows test user owns the per-user MSI,
Credential Manager entry and Scheduled Task. Administrator access is needed
for test-account preparation; running the whole lifecycle as SYSTEM does not
prove the user-context gate. Capture only safe status lines and exit codes.

1. **Inspect/install:** Windows 11 x64, exact artifact SHA/version, unsigned
   MSI observations, per-user installation and no plaintext credential file.
   Check a profile/repository path with spaces and a separate non-ASCII path.
2. **Credentials/reboot:** install the one-time credential directly from
   hidden input/stdin into Credential Manager; confirm wrong-user access fails
   closed. Reboot and log in before any manual daemon start. Inspect Scheduled
   Task principal, actual daemon identity and health with bounded output.
3. **Offline queue:** one enrolled synthetic repository, real synthetic agent
   edits/commits, no server connectivity, durable rows and enqueue-time bindings
   preserved across daemon restart; reconnect and verify server receipts by
   record ID. Never edit quarantined rows into a pass.
4. **Manual MSI lifecycle:** eligible N-1 → N → N-1, receipt and component
   digests, unchanged credential/queue/binding data and preserved other hook
   owners. Return to N if selected for remaining checks.
5. **Managed lifecycle:** after acknowledged handoff wiring and signed lab
   release authorization, N-1 → N → N-1 using higher configuration epochs.
   Child readiness is not installation success. Verify terminal result,
   installed digest/version, healthy restarted daemon and preserved queue.
   Tampered bytes, old installer protocol, unavailable signatures and equal
   versions must not install. Forced failure must preserve/restore old bytes.
6. **Rotate/revoke/offboard/uninstall:** inspect → backup → scope-specific
   dry run → typed confirmation → apply → postflight. Prove server rejection
   independently from local cleanup. Verify credentials, login registration,
   Task9-managed state/handoff material, owned hooks and MSI receipt cleanup;
   preserve other owners and unrelated files. Retry is idempotent.

Record per-agent hook/security observations separately. Numbat is not bundled
in this MSI; a fleet lease or attribution commit alone is no monitoring claim.

## Evidence rows

| ID | Current evidence | Boundary |
|---|---|---|
| IT-T9-04 | ⬜ Hosted x64 MSI build/install/uninstall rerun pending | Native fallback cannot promote this row |
| IT-T9-05 | ⬜ Rental not available; full lifecycle not run | No native Windows support claim |
| IT-T9-06 | n/a No Intune/Entra tenant | No Intune-managed claim |
| IT-M9-01 Windows | 🟡 Handoff integrated; signed lab artifacts and native cycle pending | No managed-update success claim |

PO approval covers private staging, SHA-256 recheck, no managed download,
old-version recovery and `-File` named parameters. Task20 Lead reviews the
managed_update.rs / upgrade.rs and installer changes before merge. The Lead approved the two bounded daemon outcome matches on December 11;
they are now integrated. The new test proves that an acknowledged private copy
survives original bundle cleanup, produces HandedOff rather than Installed, and
does not run a second installer on another post-shutdown call.

Founder update on December 11: Windows access will take another 7–10 days,
roughly December 18–21. The previous December 14 native cutoff cannot be met;
the old December 20 rental end is not assumed for a replacement rental. Native
acceptance remains pending until a machine and its actual rental term are
confirmed. Manual MSI baseline and managed acceptance stay separate. Full
Cargo, Windows compilation/PowerShell and independent Task20 review remain
required before merge; local Unix tests cannot replace them.
