# Task9f6 Intel recovery helper — preparation only

12 December 2026. Branch `task/Task9f6-rule-drift-gitai`, continuing accepted
investigation `7d6c22174`. Task9f remains lead. No production fix, installation,
native/privileged command, provider, staging or database call was executed here.
Neither Endpoint was changed. The earlier intentionally red Rust test remains
investigation evidence; this branch must not be merged wholesale.

## Reviewable files

- Helper: `/Users/manishmahajan/AIProjects/TrackAI-wt/Task9f6-rule-drift-gitai/scripts/task9f6-recovery/recovery.py`
- Exact read-only receipt verifier: `/Users/manishmahajan/AIProjects/TrackAI-wt/Task9f6-rule-drift-gitai/scripts/task9f6-recovery/check_server.mjs`
- Focused tests beside those files; the original 23 pure Python tests are loaded
  read-only with scratch redirected into this worktree, without copying a second
  smoke harness. Runtime definitions come from the exact original staged helper,
  checked against Main's saved SHA before execution **as TEST**, never as root.

The staged file embeds this branch's existing read-only rule snapshot collector.
Its only embedded inputs are public identity/binding and the original source hash.
Main pins the complete staged recovery source; the printed TEST command requires
that hash. Staging uses an administrator transfer, exclusive creation and owner-only
permissions. Collection verifies the staged source hash, drops groups/GID/UID to
TEST **before** executing definitions, and calls only `complete_saved`, never batch.

## Behavior and stop boundaries

1. Save/read an immutable private rule snapshot **first**. An incomplete/unstable
   initial snapshot stops before lifecycle/provider work. Revalidate the existing
   Codex fixture, exact HEAD, real original action and Note; preserve their hashes.
2. Verify installed N hash, enrollment, monitor lease, bootstrap hash and fleet
   epoch6/configuration. Exact target + all signed-manifest bytes already matching
   means skip restart. The helper checks cached payload/content digests and uses
   the existing helper's native accepted-state semantics; it does not invent an
   independent signature verifier or claim to inspect daemon validation memory.
3. Otherwise persist the old PID, snapshot and once-only marker before one
   `git-ai bg shutdown`. Wait up to 45 seconds for that PID to exit; only then
   issue one `launchctl kickstart gui/<TEST uid>/com.usegitai.bg`. No `-k`, hard
   shutdown, `bg restart`, retry loop, forced refresh, policy or credential change.
   Wait up to 90 seconds for new PID, unchanged identity/bootstrap/exact fleet
   bytes, active latest monitor lease, expected target and exact manifest.
   Failure preserves checkpoints and reports a safe phase/reason/function. The
   last recovery observation is preserved privately. A consumed marker permits
   observation only, never a second shutdown or kickstart. A startup failure may
   require Lead intervention; there is no automatic rollback or recovery rewrite.
4. Once ready, one new `/usr/local/bin/codex exec --json --sandbox workspace-write`
   in the existing codex lab requests **only** `cat .env.test`. No new edit or
   commit. A durable started marker precedes invocation; timeout/interruption
   cannot authorize another invocation. Save real JSON transcript privately,
   require a new actual session and exactly one successful completed shell read
   containing the known fake value, and recheck original fixture/HEAD/Note plus
   native identity and rules. Provider timeout is 240 seconds.
5. Read up to 16 current/rotated Numbat files, each bounded to 32 MiB. An absent
   initial record file is empty input, not a failure or success. Match new session,
   source=codex/type=hook, project hash, actual cited shell event and time window.
   Normal events use normalized `project_path`; findings use `project_path_hash`.
   Deduplicate by actual finding identity, not inode. Conflicting duplicates stop.
   Preserve the matching raw records privately so rotation does not erase proof.
6. Match the actual activity time to a valid monitor lease, and independently
   select the v2 lease at `detected_at`, as installed source does
   (`src/security/shipper.rs:145`; API `v2-storage.ts:599`). Require the activity
   and detection both fall inside that exact lease. The server query requires
   v2 exact record/tenant/machine/repository/bundle/source/type/new session/lease
   plus server `occurred_at = detected_at` and lease times. No row absence or queue
   disappearance can pass. PostgreSQL connection/transaction are read-only.

Main `collect` can finish a delayed finding from the already saved transcript;
there is no need to repeat TEST batch or a provider. It writes only private
inspection checkpoints, never native policy/queue data. Missing/incomplete
provider evidence stops safely. Delayed normal delivery is polled up to 90 seconds;
repeat **collect only** after delays. An existing exact saved receipt is validated
and reused. Original missing findings are not fabricated or retrospectively fixed.

Private TEST checkpoints live in
`/Users/trackaimdmtest/TrackAI-Task9f6-private/recovery/`.
Main checkpoints live in this worktree's `target/task9f6-recovery/`.
Nothing touches Mini, other agents, auth files, trust floors, queues, or ring state.

## Minimal founder sequence for Lead review, not an execution request

**Main**, after Lead reviews this commit:

```sh
cd /Users/manishmahajan/AIProjects/TrackAI-wt/Task9f6-rule-drift-gitai
python3 scripts/task9f6-recovery/recovery.py stage
```

**Intel trackaimdmtest console:** run the single exact `test_console_command`
printed by stage, including its SHA. It has this form:

```sh
/usr/bin/python3 /Users/Shared/TrackAI-Task9f6-Recovery/recovery.py batch --sha256 <SHA_PRINTED_BY_STAGE>
```

**Main:**

```sh
cd /Users/manishmahajan/AIProjects/TrackAI-wt/Task9f6-rule-drift-gitai
python3 scripts/task9f6-recovery/recovery.py collect
```

Expected native success: `Intel_recovery=native_passed_exact_server_receipt_pending`.
Expected receipt success:
`Intel_recovery_exact_receipt=passed_record_scope_session_source_bundle_activity_lease`
(or `passed_saved_read_only` on reuse). Any stop goes to Lead with the safe summary;
do not delete markers, repeat providers, clear state or improvise lifecycle commands.

## Focused validation

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/task9f6-recovery -p 'test_*.py'
node --test scripts/task9f6-recovery/check_server.test.mjs
PYTHONDONTWRITEBYTECODE=1 python3 scripts/task9f6-recovery/recovery.py preview
```

36 Python tests pass: the 23 existing reference tests plus 13 new source-hash,
transfer-program syntax/privilege ordering, resume decisions, latest-off/expiry,
record parsing/rotation, activity/citation/source/session/manifest scope cases.
Three JavaScript tests pass, including negative receipt scope/session/source/lease
and time cases. Preview and `git diff --check` pass. These are parsing/resume/scope
checks, **not macOS shutdown, launchctl, Codex or receipt acceptance**. No Cargo
suite or release build was run. Lead retains all live acceptance decisions.
