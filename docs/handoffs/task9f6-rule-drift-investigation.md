# Task9f6 rule drift: source investigation for Task9f Lead

Date: 12 December 2026. Owner of live gates remains the existing Task9f chat;
Task20 owns `src/security`. This branch is an investigation, **not merge-ready**:
it includes an intentionally failing recovery regression and no production fix.

Branch: `task/Task9f6-rule-drift-gitai`.
Base: installed N source `53587c168101e734140f973325771354b75275c9`.
Use `git rev-parse HEAD` for the final investigation commit containing this file.

## Result and confidence

**Proven source defect, high confidence:** an already validated daemon only
reconciles its applied rules after a fresh lease response has been fetched and
verified. If current is reset to placeholder, or the version files change,
an unsuccessful lease fetch leaves the drift intact despite a valid local
lease and cached signed bundle. The new regression reproduces this without any
native Endpoint, network, provider, keychain, daemon or trust-store access.

**Intel initiating writer remains unproven.** The supplied summaries establish
an enabled rule in the cached bundle, disabled current YAML, a manifest mismatch,
and working Codex hook records. They do not contain current's symlink target,
the daemon's validated in-memory state, last refresh outcome, or writer timing.
Do not report package reset, cache corruption, Keychain refusal, or expiry as
the established Intel root cause. No evidence supports a Numbat redaction cause.

Read-only evidence used: the three `saved-inspection-*.json` files under
`/Users/manishmahajan/AIProjects/TrackAI-wt/Task9f6-intel-smoke/target/task9f6/`,
particularly `saved-inspection-1797079863464706000.json:100-108`.

## Source findings (installed N base; paths relative to this worktree)

| Path and lines | Finding and consequence |
| --- | --- |
| `src/security/policy_apply.rs:155-209` | Configured wrapper moves inactive/unvalidated state to placeholder **before** loading delivery runtime and before obtaining credentials. Missing runtime, binding failure or credential refusal returns before `PolicyApplier` can revalidate/repair. |
| `src/security/policy_apply.rs:181-238` | Unchanged fleet lease hint permits early `NoChange` until the process-local refresh deadline. Success/NoChange waits 3600 s; retry delays are 60, 120, 240, 480, 960, then 1920 s. There is no local integrity probe in that bypass. A changed hint bypasses it. Credential lookup occurs even before this deadline check. |
| `src/security/policy_apply.rs:523-551,632-675` | Restart cache validation runs before GET, but **validated** state skips it. GET error, 503, other non-200, or lease-not-issued 404 returns before `reconcile_current`; refused/replayed remote leases can bypass reconciliation too. |
| `src/security/policy_apply.rs:783-839,997-1089` | Reconciliation authenticates payload digest against already-validated state, checks exact manifest bytes, stages/checks/publishes repaired files, and switches current. The mechanism is useful, but unreachable on the above exits. It requires the expected version directory to exist; a missing directory is `Failed` and the existing online branch clears applied metadata and refetches. |
| `src/security/policy_apply.rs:842-976` | Unvalidated restart re-verifies cached signed leases and bundle and restores rules before remote GET. This explains why existing restart-corruption tests pass while the running-daemon offline case fails. |
| `src/security/policy_apply.rs:299-343,978-995` | Placeholder disables all builtin IDs, including the env rule. Missing active lease (or unvalidated state) causes a symlink switch; checker unavailable during restart validation deactivates while preserving trust progress. |
| `src/security/activation.rs:34-44`; `src/security/lease_state.rs:100-111,127-165,219-250` | Lease context is a process-wide OnceLock, loaded once and marked unvalidated until authenticated. Disk state and daemon memory can differ; disk lease counts alone do not prove the daemon is active/validated. `lease_at` is a memory/time gate, not a disk-integrity check. |
| `src/daemon/telemetry_worker.rs:51,498-518,538-570,600-601` | One security worker refreshes, polls, queues status, flushes, then waits two seconds. Polling continues after a refresh error. This two-second tick does not override the wrapper's remote refresh deadline. |
| `packaging/macos/scripts/postinstall:54-85,99-106` | Combined PKG unconditionally recreates disabled placeholder files and atomically resets current to placeholder before installing user binary/hooks. It does not itself authenticate/restore cached signed rules or start a replacement daemon at this point. This is a concrete possible writer, not proof it ran at the divergence time. |
| `src/fleet/managed_update.rs:15-29,181-199,576-628`; `src/daemon.rs:9701-9737`; `install.sh:325` | Managed component update verifies staged authorization and invokes the release's component installer after daemon shutdown; it is not the combined PKG postinstall. The local `install.sh` installs hooks and has no security-rule writer. Do not attribute the PKG placeholder reset to the four-stage component ring without evidence. Exact installed release scripts were not fetched. |
| `src/security/health.rs:247-260` | Reported active digest checks symlink-name suffix, not current rule bytes. Thus digest/lease acceptance is not a full materialization-integrity proof. A target with the correct name but altered bytes can appear applied. |

Numbat source was read-only at the requested exact commit
`20a5a52bab41c9bf6ee857efd43c7b198b055de5`:
`cmd/numbat/hook.go:352-366` builds the engine for each short-lived hook;
`cmd/numbat/rules.go:99-138` loads directory overrides, which replace builtin IDs;
`internal/pipeline/pipeline.go:132-143` evaluates the original normalized event.
Endpoint memory does not supply the Numbat hook's rule engine. Local disabled
overrides can suppress findings while the seven normal events still appear.

## Focused regression and validation

`src/security/policy_apply.rs` adds
`validated_cache_repairs_placeholder_before_unavailable_lease_fetch` beside the
existing cache-recovery tests. It applies the synthetic monitor lease/bundle,
keeps the same validated store alive, changes version YAML to disabled, resets
current using the real placeholder helper, returns HTTP 503, and requires
restoration from cached bytes with no new ack or lease-history change.
It uses the existing PolicyApplier temp-directory fixtures because it exercises
rule materialization, not Git ingestion/attribution; no TestRepo or native daemon
is needed. Fake trust/checker results isolate reachability, not cryptography or
real Numbat compilation.

Validation (Rust 1.93.0, offline dependencies, isolated worktree target):

```sh
RUSTUP_TOOLCHAIN=1.93.0 CARGO_NET_OFFLINE=true task test CARGO_TEST_ARGS=--lib TEST_FILTER=validated_cache_repairs_placeholder_before_unavailable_lease_fetch
```

**Expected RED:** 0 passed, 1 failed at `policy_apply.rs:2696`: current target
was `placeholder`, expected the signed bundle's version directory. The HTTP
result assertion (`Retry`) passed before that assertion. This reproduces the
installed-base behavior; no production fix was applied.

```sh
RUSTUP_TOOLCHAIN=1.93.0 CARGO_NET_OFFLINE=true task test CARGO_TEST_ARGS=--lib TEST_FILTER=security::policy_apply::tests EXTRA_TEST_BINARY_ARGS='--skip validated_cache_repairs_placeholder_before_unavailable_lease_fetch'
```

**Controls GREEN:** all 21 existing policy-apply tests passed, including restart
corruption repair, postinstall/expiry placeholder repair with HTTP 200, off lease,
checker unavailable, replay and server-ahead cases. No full Cargo suite ran.
`rustfmt --edition 2024 --check src/security/policy_apply.rs` and
`git diff --check` passed. Collector synthetic checks passed for placeholder,
valid version, changed bytes, symlink refusal and unexpected target. Those
collector checks used temporary synthetic files only; no native state was read.

## Proposed minimal fix for Task20/Lead review (not implemented)

Reuse `revalidate_cached`, `stage_bundle`, `directory_matches`, the checker,
`StagedRules::publish` and `switch_current`. Separate **local authenticated cache
maintenance** from remote renewal/acknowledgement scheduling:

1. With the existing enrollment binding, perform startup cache authentication
   before requesting a network credential. Preserve fail-closed behavior when
   trust/checker/identity validation is unavailable. Never promote raw disk
   metadata into validated memory.
2. For an already authenticated, still-active latest lease, check the expected
   current target and exact manifest files independently of the remote refresh
   deadline/credential/GET. On drift, stage/check/publish the cached bundle and
   switch current. Preserve lease history, signature bytes, trust floors, and
   acknowledgment identity. Do not synthesize a new lease or extend expiry.
   Do not restore an older active lease over a newer off/expired lease; preserve
   the existing 60-second server-ahead treatment explicitly.
3. Avoid spawning five Numbat checks every two seconds: probe target/manifest
   bytes using the existing equality helper and run the checker on actual repair
   or initial authentication. Keep this in the blocking security worker, away
   from trace2 ingestion. Serialize local mutation with refresh; do not create
   an additional writer/worker. Handle a missing cached directory by staging the
   authenticated bundle bytes directly rather than requiring a remote download.
4. Keep the existing remote deadline, credentials, GET, revocation/off handling,
   and acknowledgements after local maintenance. Local repair failure must not
   prevent processing a newly received off lease. A single local-repair helper
   should serve both the configured wrapper and direct PolicyApplier refresh so
   tests cannot bypass the scheduling defect again.

Moving only `reconcile_current` above GET would pass the new test, but would
leave credential and wrapper-backoff gaps. Treat that as an incomplete fix.
Before implementation approval, add focused cases for wrapper backoff and locked
credentials, off/expired leases, missing version directory, checker unavailable,
and restart authentication. Existing happy-path and corruption tests remain
controls. No contract or trust-floor redesign is proposed here.

## Bounded recovery with existing artifacts, for Lead execution only

First preserve the rule snapshot below. A restarted installed N daemon can use
its existing `revalidate_cached` path to authenticate the retained lease/bundle,
stage/check/restore rules locally **if** the identity/runtime binding is available
and trust and Numbat checks pass. It still needs the wrapper to get past credential
lookup before reaching that path; a restart is therefore a conditional recovery,
not a guaranteed fix. Have Lead decide any restart timing around Mini gates.

After any Lead-authorized recovery, require exact manifest matches, current
pointing to the expected version, a currently valid monitor lease and unchanged
native identity/bootstrap/build. A fresh provider run, if needed, belongs to
Lead. Restoring files cannot retroactively create the missing live finding.

No manual YAML edits, symlink edits, cache/trust-floor deletion, credential
rotation, policy republishing or release rebuild/reinstall is warranted by this
investigation. Neither installed Endpoint was changed or restarted here.

## One narrowly necessary read-only collector (not run on either Endpoint)

`docs/ops/task9f6_rule_snapshot.py` distinguishes placeholder target vs damaged
version vs absent version, compares cached and current files against the bundle
manifest, and records state/current/hooks-installed timestamps. It prints only
summary metadata, lease windows and counts, never identities, rule contents,
signed bytes, credentials or private filenames. It does **not** verify signatures,
read daemon memory, contact a service, or execute an installed binary. Its state
and link stability flag does not prove file-level atomicity against another writer.

For Lead to include in a single existing read-only inspection on the affected
Intel account (no request to founder made by this investigation):

```sh
python3 /Users/manishmahajan/AIProjects/TrackAI-wt/Task9f6-rule-drift-gitai/docs/ops/task9f6_rule_snapshot.py --security-dir "$HOME/.git-ai/internal/security"
```

If Lead already has the following fields, use those instead: current target and
mtime; state mtime; hooks-installed mtime; expected-version vs current manifest
counts. Correlate with already available daemon start time and sanitized refresh
outcome/timestamp categories (no raw auth logs). Target/timestamps distinguish
candidate writers; runtime outcome distinguishes credential/GET/backoff from
an active writer or wrong-path/memory discrepancy. A snapshot alone cannot prove
which process wrote the files. Do not rerun the four-stage ring.

## Scope retained

No main/other-session writes, installed binary invocation, provider run, native
state write, cloud/auth/secret read, push, merge, full Cargo suite or release
artifact build/install. Only an isolated library-test executable was compiled.
The separate expiry/trust-floor issue remains Task20-owned; no shared root cause
is established. Deliver this handoff through founder to Task9f Lead.
