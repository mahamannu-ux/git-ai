# Task20 Endpoint fixes handoff (GitAI): rebase, IT-T20f-02, W62

Branch `task/Task20-endpoint-fixes-gitai` from `main` `4315b46fe`. It carries sessions a and b (rebased; their own handoffs are `docs/task20-endpoint-fixes-a-handoff.md` and `docs/task20-endpoint-fixes-b-handoff.md`) and this session's three parts. Prompt: `TrackAI-v1/Claude outputs/NEXT_CHAT_Task20-endpoint-rebase-W62_PROMPT.md`. Companion TrackAI branch: `task/Task20-kms-fixtures` (`36e25fc`). Monitor-only: nothing here prevents anything.

## At a glance

| Part | Item | Status |
|---|---|---|
| 1 | Sessions a and b rebased onto `main` `4315b46fe` | ✅ one conflict, both sides kept; founder full `cargo test` passed 2026-12-07 |
| 2 | IT-T20f-02 live-KMS bundle and lease on the Endpoint | ✅ fixtures from the founder's KMS run (2026-12-06), checked in; test passes and no longer skips |
| 3 | W62: findings in an enrolled repository say `enrolled` | ✅ unit and `TestRepo` tests (sandbox); 🟡 founder live check on the next installed build |

## Decisions for the Task20 lead

1. **Where the local folder comes from (W62).** The delivery policy has repository URLs and IDs but no local paths, and GitAI kept none. The daemon now remembers each working tree it processes a checkpoint or a commit for: one call in `src/daemon.rs` `apply_checkpoint_side_effect` and one in `src/authorship/post_commit.rs` `record_commit_metrics`. These are Task2-shared files, a one-line call each, approved by the founder on 2026-12-06. For a folder handled in the last 10 minutes it costs one in-memory lookup. Otherwise it reads the delivery policy and the repository's config file (no git process) and writes one SQLite row, through a connection that opens only this table and waits at most 250 ms for the shipper. Never on trace2 ingestion. A folder without a remote is tried again at its next checkpoint.
2. **What is stored.** Folder and normalized remote URL, in `security-findings.db` table `security_repository_folders`, only when a TrackAI delivery policy is installed, at most 512 folders (least recently seen dropped). Local only: no folder or hash is uploaded or logged. Enrollment is checked when the shipper reads the table, not when a folder is noted, so a repository enrolled later matches without being noted again. Before matching, every folder remembered for an enrolled repository is checked against its current remote (its config file, no git process; discovery must land exactly on that folder). A deleted checkout, a changed or removed remote, or a folder reused for another repository matches nothing and is forgotten, so a finding never carries a previous repository's ID (Codex review P2).
3. **The hash.** It reuses the existing `records::hash_project_path`, which ports Numbat `20a5a52` `model.HashPath` (trim, `\` to `/`, Go `path.Clean`, `"sha256:" + hex`). Ten paths hashed by Numbat's own code were added to its tests. Each folder is matched under its own spelling and its symlink-resolved one.
4. **Unknown stays unknown.** A finding without a hash, from another repository, or from an agent started in a **subfolder** of a repository stays `not_enrolled`. A hash cannot be traced back to a parent folder.
5. **Person decisions get no repository.** The prompt asked for the same map on person-decision records, but the frozen upload contract `security-upload-v2` gives `permission_event` no `repository` field (`additionalProperties: false`), and the answers Claude Code and Codex record carry no folder. The contract is unchanged. A person's answer still joins its tool call exactly (`join: exact`); whether the server carries the finding's repository over to it is not checked here. E20 reviewers should not expect `enrolled` on permission events.
6. **The day-one scan uses the same map**, so a finding found at rest in an enrolled repository is `enrolled` too.
7. **IT-T20f-02 is self-contained.** The test reads only `tests/fixtures/kms-live/`, so a missing fixture fails instead of skipping. The `$TRACKAI_KMS_FIXTURES` and `_bundles` fallbacks are gone. The fixtures are public bytes: two DSSE envelopes, the platform root document, two SPKI keys and a README, with synthetic tenant and machine IDs.
8. **TrackAI script.** On failure, `task20-kms-fixtures.ts` now prints the signer's cause chain (a gRPC code name or the failed check, never key material). The first run failed with an unexplained "refused to sign". The founder's rerun with the quota project set signed with the expected keys.

## What changed

### Part 1: rebase
- `src/security/delivery_queue.rs` was the only conflict. Main's tool-call and permission-request types, `TOOL_CALL_DAYS`, `insert_record` and `add_counters` were kept next to a's `UNREACHABLE_CODES`, `NUMBAT_KINDS_SQL`, `is_numbat_kind` and `add_column_if_missing`. `shipper.rs` merged cleanly. Task13h person decisions use the existing `permission_event` kind, so a's revival and final-state rules cover them unchanged.
- The `mdm/` and `telemetry_worker.rs` conflicts the prompt expected did not occur: a+b and main touched none of the same lines there.

### Part 2: IT-T20f-02
- `tests/fixtures/kms-live/` (6 files) and `tests/trust_kms_live.rs`: the Endpoint's `verify_trusted` (production, pinned Task15n root) verifies the bundle as `policy_bundle` and the lease as `activation_lease`. It refuses each under the other purpose, checks that the lease names the bundle digest, and accepts both S forms of the DER signature. Key IDs `sha256:ba2d7a65…` and `sha256:798d56cf…`, root pin `sha256:1a04c0b4…`, signed 2026-12-06T06:21:17Z.

### Part 3: W62
- `src/security/repository_folders.rs`: `note`, `enrolled_path_hashes`, `enrolled_path_hashes_in`.
- `src/security/delivery_queue.rs`: `note_repository_folder`, `note_repository_folder_at` (the daemon-side write), `repository_folders`, table `security_repository_folders`.
- `src/security/shipper.rs` `poll_configured_security_records` now takes the enrolled URL-to-ID map and builds the hash map from the queue it already has open.
- `src/metrics/delivery.rs`: `enrolled_repository_ids` (URL to repository ID, enrolled entries only).
- `src/daemon/telemetry_worker.rs`: the ShipperPoll step passes the enrolled repositories in place of the empty `HashMap` (the step order is unchanged). `src/security/day_one_scan.rs` builds the same map from its queue.

## Known limitations
- A repository is matched only after the daemon has processed a checkpoint or a commit in that folder since it started. A finding in an enrolled repository before that is `not_enrolled`. On an installed Endpoint the first agent edit (checkpoint) registers it.
- Agents started in a subfolder of a repository: `not_enrolled` (decision 4).
- A delivery policy installed while the daemon runs is noticed for folders not yet seen in that run. Folders already seen are noted at the next daemon start (install restarts it) or a day later.
- Person-decision records (`permission_event`) carry no repository (decision 5).
- Eviction keeps the 512 folders seen most recently, refreshed at most every 10 minutes per folder.
- A folder reused for a newly enrolled repository is `not_enrolled` until the daemon notes it again (its next checkpoint after the 10-minute refresh, or a restart). This fails closed.
- From session b: Windows still kills only the direct child on timeout; corrupt rule repair waits for the next restart or lease response.

## Test coverage
- `src/security/records.rs`: `repository_hash_equals_numbats_own_output` (ten paths from Numbat's own code). `src/security/repository_folders.rs` (Unix): `only_enrolled_repositories_are_matched_under_both_spellings`.
- `src/security/records.rs`: `finding_in_an_enrolled_folder_names_its_repository_and_others_stay_not_enrolled` (enrolled with its ID; subfolder, other repository and missing hash are `not_enrolled`; no path, path hash or `project_path_hash` in the upload).
- `src/security/delivery_queue.rs`: `repository_folders_are_updated_in_place_and_bounded`.
- `tests/integration/security_repository_folders.rs` (`TestRepo`): `enrolled_working_tree_is_remembered_and_matches_numbats_hash`, `without_a_trackai_delivery_policy_no_folder_is_remembered`.
- `tests/trust_kms_live.rs`: both IT-T20f-02 tests now run on the checked-in fixtures.
- Sandbox runs (Intel Mac), after the review fixes: `cargo test --lib -- security::` 89 passed; `--lib -- telemetry_worker day_one process_timeout mdm::` 309; `--test integration security_repository_folders` 2; `commit_metric_metadata` 3 (before the fixes); `--test trust_kms_live` 2; clippy clean on the touched files. The full `cargo test` is the founder's run (CI is blocked).
- **Founder's full run (Intel Mac, 2026-12-07, at `ced8e4263`):** `cargo test --no-fail-fast -- --skip debug_diagnostics`: every binary `ok`, 0 failed (lib 2439 passed, integration 3417 passed / 91 ignored); `debug_diagnostics` alone: 1 passed. Two earlier attempts showed the known harness noise, not regressions (AGENTS.md gotcha 14). First, `debug_diagnostics` timed out under full parallel load and restarted the shared test daemon, so every later integration test failed. Second, `git::sync_authorship::tests::fetch_missing_notes_pulls_sources_from_http_backend_when_refs_fetch_fails` (code this branch does not touch) failed once under load and passed alone. Run `debug_diagnostics` separately on this Mac.
- Independent review (a fresh review subagent, 2026-12-07): the rebase and fixtures were clean; the hash port was correct. One must-fix: the hash duplicated `records::hash_project_path`, so the code reuses it now. Five should-fixes, all fixed: a folder without a remote was skipped for the whole run; every 2-second tick opened the queue a second time to build the map (it now uses the shipper's open queue); the daemon-side write opened the whole queue with a 5-second busy wait; eviction counted first sighting rather than last; the person-decision limitation was undocumented. The symlink test now runs on Unix only.

## Cross-agent review (Codex, 2026-12-07): fix first, 3 items, all fixed; re-review at `ced8e4263`: ready to push
1. **P1, slow Keychain denial could delete queued records** (session a4 code). The pause now starts when the store answers, not when the read began (`src/auth/machine_credentials.rs` `load_with_backoff` reads a clock before and after). A refused managed-store read is now reported as `MetricDeliveryRuntimeError::CredentialLocked` instead of `CredentialNotFound`, and security delivery keeps the rows for it, whether or not a pause is still running (`src/security/delivery.rs` `credential_miss`). Tests: `a_slow_denial_still_gets_the_full_pause` (a 60-second denial), `managed_store_refusal_is_reported_as_locked_not_missing`, `a_refused_credential_read_keeps_rows_and_a_missing_one_does_not`.
2. **P2, stale folder mappings could assign the wrong repository.** Fixed as described in decision 2, with a 10-minute note refresh. Test: `stale_folders_never_carry_the_old_repository_id` (unchanged, changed remote, removed remote, reused folder, checkout deleted inside another repository).
3. **P2, credential health in uploaded debug logs** (session a4 code). The backoff log line is removed: every tracing level can reach the uploaded daemon log with `GIT_AI_DEBUG=1`. The local report stays the forwarder state (`git-ai fleet security status`).
Sandbox after the fixes: `cargo test --lib -- security:: telemetry_worker day_one process_timeout mdm:: machine_credentials metrics::delivery` 405 passed; `--test integration security_repository_folders` 2; clippy clean on the touched files.

## Integration test impact
- IT-T20f-02: ✅ in the sandbox on real KMS signatures; runs in every `cargo test` from now on. Non-blocking once the founder's full run passes.
- ~~**FOUNDER:** full `cargo test` on this branch. Blocking: the PR.~~ Passed 2026-12-07 (see Test coverage).
- **FOUNDER:** on the next installed build (Task9f3), raise a finding from an agent started in the enrolled lab repository's root after one agent edit there, and confirm the server shows `enrolled` with the lab repository's ID. Blocking: W62 ✅.
- E20-08 and E20-09 reruns from session b still apply. Nothing here changes the meaning of E20-01/02/06/08/09. One change: from this build, findings in enrolled repositories carry `repository.kind = enrolled`, where every earlier build sent `not_enrolled`.

## Effort
Estimate 0.18× T6 (prompt) to 0.20× (mine, for the W62 path source). Actual about 0.22× T6: the path source was not in the prompt and needed a new daemon-side record, and the first KMS run needed a diagnosis round.
