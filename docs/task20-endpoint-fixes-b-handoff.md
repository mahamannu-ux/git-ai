# Task20-endpoint-fixes-b handoff (GitAI)

Branch `task/Task20-endpoint-fixes-b-gitai`, base **session a's tip** `task/Task20-endpoint-fixes-a-gitai` @ `59888ad17` (itself on `task/Task17-upstream-sync-gitai` @ `4b0199fd5`). Founder decision 2026-12-01: run b in the same chat as a, stacked on a, and review a and b together.
Session b of the Task20 Endpoint fixes: recovery, scans, editor probes and the KMS test (b1–b4). Monitor-only; nothing here prevents anything.
Companion TrackAI branch: `task/Task20-kms-fixtures` (one script, `apps/api/src/features/security/task20-kms-fixtures.ts`).

## At a glance

| # | Item | Status |
|---|---|---|
| b1 | Cached-YAML recovery and stale-lease replay (E20-08) | ✅ unit tests (sandbox); 🟡 founder E20-08 rerun on the next installed build |
| b2 | Cursor zero-artifact scan (E20-09) | ✅ unit tests with Numbat's real output (sandbox); 🟡 founder E20-09 rerun |
| b3 | Editor-CLI probe follow-ups | ✅ unit and installer tests (sandbox) |
| b4 | Live-KMS signed bundle and lease (IT-T20f-02) | 🟡 test written and skips until the founder generates the fixtures; blocks the first customer build |

## What changed

### b1 Cached-YAML recovery and lease replay (E20-08)
- **Cause of the live mismatch:** after a restart, the cached-state check found the edited rule file, cleared the accepted leases and fell back to the placeholder. The refetched bundle then failed again, because staging refused a version folder that already existed with different bytes. The lease was refused as `bundle_digest_mismatch` on every refresh until the file was restored by hand.
- `src/security/policy_apply.rs` `stage_bundle` (`:1032`): a cached version folder that does not match the signed bundle is rebuilt from the verified bytes in a staging folder. `publish` (`:1306`) swaps it in: the bad folder is renamed aside, the rebuilt one renamed into place, the old one removed. If the second rename fails, the old folder is put back and the staging folder removed. `current` names the folder, so it is missing only between the two renames (microseconds, and only while repairing an already-corrupt folder). This works offline, from the signed bundle already held in the state file, so a restart repairs the rule without the server and without a new acknowledgement or refusal.
- `reconcile_current` (`:786`) now uses that staged result (check, publish, point `current` at it). Before, it validated and then checked the unrepaired folder.
- **Placeholder never activates monitoring:** every path that falls back to the placeholder clears `applied_digest`, and health reports the active bundle from the `rules/current` link (`src/security/health.rs:248`), so a placeholder shows no active bundle. Record admission (`lease_at`, `current`) is deliberately unchanged: gating it on the applied digest would drop findings detected under the earlier valid lease (review finding 3).
- **Stale-lease replay is bounded:** the state keeps `newest_lease_issued_at`, the newest `issued_at` ever accepted. It survives a state reset (`discard_untrusted`, `deactivate_preserving_trust`). `newest_accepted_issued_at` takes the larger of that mark and the accepted history (so state written by an older build is still guarded), and ignores a mark beyond the clock-skew allowance (so a corrupt value cannot block every lease). A lease older than it returns `NoChange` before any reconcile, refusal or bundle fetch (`:622`): a replay changes nothing, sends nothing and costs one GET, and the newest lease is still accepted again after a reset.
- Schema: one new optional field in `security/state.json` (`newest_lease_issued_at`, `serde(default)`), so old files load. An older binary reading a newer file sees an unknown field and starts from the off state (the existing fail-closed load).

### b2 Cursor zero-artifact scan (E20-09)
- `src/security/day_one_scan.rs` `no_artifacts_summary` (`:169`) accepts exactly Numbat's two "nothing to scan" shapes (Numbat `20a5a52` `cmd/numbat/scan.go:175` and `:248-253`): one `no agent artifacts found for --agent <agent> …` error (no root at all), or the pair `info "scan complete: 0 discovered, 0 parsed, 0 findings"` + `error "no agent artifacts found to scan"` (root exists but is empty: Cursor before its first transcript). The summary's `diagnostics` count must match; both shapes are checked against real Numbat output. Anything else (an extra warning, another message, another level, a nonzero count) is still a failure.
- Fixtures `tests/fixtures/numbat/cursor-no-history*.ndjson` (empty `.cursor/projects`) and `codex-no-root*.ndjson` (no `.codex` folder) are the real output of the installed `numbat v0.2.0-trackai.1`, with host, user, uid and home path redacted (`tests/fixtures/numbat/NOTICE.md`). An unreadable folder adds a warning or error diagnostic, so it still fails.
- Diagnostic text is read only to classify the run; it is never queued, uploaded or logged (the test checks the queued projections).

### b3 Editor-CLI probe follow-ups
- `src/process_timeout.rs`: every timed command starts in its own process group (`process_group(0)`, Unix) with stdin null, so no child can stop on a terminal read. This also covers the `git-ai debug` self-check callers; Ctrl-C on `git-ai debug` no longer reaches the child directly, which stays bounded by its timeout. On timeout, `kill_process_tree` (`:207`) sends `SIGKILL` to the whole group, so an Electron child that a `cursor`/`code` shell wrapper started without `exec` does not survive. Windows keeps killing the child only (see limitations).
- `src/mdm/utils.rs` `install_vsc_editor_extension` now runs through the same bounded helper: 120 s across its three attempts, stdin null (`:742`). Callers in `src/mdm/agents/` are unchanged.
- Fake editors: `resolve_editor_cli` consults `GIT_AI_TEST_EDITOR_CLI_DIR` (debug builds only; `:237`), which replaces every lookup with `<dir>/<cli>`. In unit tests with the variable unset it resolves nothing. `tests/async_mode.rs` and `tests/integration/install_hooks_comprehensive.rs` point it at an empty folder, so `install-hooks` never runs the host's Cursor or VS Code CLI. `stdin(Stdio::null())` stays at both probe sites.

### b4 Live-KMS bundle and lease (IT-T20f-02)
- The Task15n gate-6 artifacts were never saved (signed in memory, verified in TypeScript only). New TrackAI script `task20-kms-fixtures.ts` signs one synthetic compiled bundle and one lease naming its digest with the live `policy_bundle` and `activation_lease` keys, through the production signer path (`securitySignerFromEnv` in production mode: root chain checked from the pin, key used only while the latest root lists it active). It verifies both with TypeScript `verifyTrusted` first, then writes public bytes only: the two envelopes, the stored platform root documents, the two SPKI keys and a README (key IDs, digests, root pin, signing time).
- `tests/trust_kms_live.rs`: the Endpoint's own `verify_trusted` (production, pinned root, audience platform) verifies the bundle as `policy_bundle` and the lease as `activation_lease`, refuses each under the other purpose, checks the lease names the bundle digest, and checks a changed payload byte fails. The fixtures must carry the Task15n root pin and the two Task15n key IDs (constants), and the README, envelope and SPKI key IDs must agree, so a self-made key set cannot pass. It also checks the DER signature converts to raw `r||s` and verifies against the SPKI key, and that both S forms (KMS does not normalize S) are accepted. Until the fixtures are copied into `tests/fixtures/kms-live/`, the test reads `$TRACKAI_KMS_FIXTURES` or `~/AIProjects/_bundles/kms-fixtures` and skips with a message when neither has them; `TRACKAI_REQUIRE_KMS_FIXTURES=1` turns the skip into a failure.
- Checked in the sandbox: the `p256` verifier accepts high-S and low-S forms of the same signature (80/80 in a throwaway check), so a high-S KMS signature cannot fail the Endpoint.

## Deviations
- b1: a corrupt cache is repaired from the signed bundle held locally rather than refetched; the refetch path still covers a missing folder or missing signed bytes.
- b4: the fixtures include the stored root documents (public), so the Rust test runs the full trust chain instead of a key-only check.

## Known limitations
- b1: a corrupt rule folder is repaired at the next restart or the next lease response; while the daemon runs offline the corrupt file stays until then.
- b3: Windows still kills only the direct child on timeout (no job object). The Endpoint package is macOS-first; record for the Windows gate.
- b4: the test passes vacuously until the fixtures exist; IT-T20f-02 stays 🟡 until the founder generates them and they are committed.
- b1: the repair needs the signed bundle bytes in `state.json`; a state file from before Task20g that lacks them still refetches.

## Test coverage
- `src/security/policy_apply.rs`: `corrupt_cached_rule_is_rebuilt_from_the_signed_bundle_after_restart`, `placeholder_rules_never_claim_an_applied_bundle`, `replayed_older_lease_changes_nothing_even_after_a_state_reset`, `replay_guard_covers_state_written_before_the_mark_and_ignores_a_future_mark`; `placeholder_after_reinstall_or_expiry_is_repaired_before_no_change` now expects an in-place repair.
- `src/security/day_one_scan.rs`: `numbats_real_no_root_output_is_an_empty_scan`, `numbats_real_cursor_no_history_output_is_an_empty_scan`, `cursor_without_history_completes_the_day_one_scan_on_the_first_attempt`.
- `src/process_timeout.rs`: `timeout_stops_a_wrapper_child_that_was_not_execed`. `src/mdm/utils.rs`: `extension_install_is_bounded_and_uses_the_fake_editor`, `unit_tests_never_resolve_the_host_editor`.
- `tests/trust_kms_live.rs`: `it_t20f_02_live_kms_bundle_and_lease_verify_on_the_endpoint`, `it_t20f_02_kms_der_signatures_verify_in_either_s_form`.
- Review: an independent review subagent found one must-fix (the replay guard ignored state written before the new mark) and seven should-fixes. Fixed: the mark now falls back to the accepted history and ignores a future value; the `current()` gate that could drop findings was removed; a failed folder swap restores the old folder; stdin is null for every timed command; the no-root Numbat shape has a real fixture; the KMS test pins the Task15n root and key IDs and can be made mandatory. Not changed: the two-rename window (documented above); repair while the daemon runs and the server is unreachable waits for the next restart or lease response; `GIT_AI_TEST_EDITOR_CLI_DIR` is not set for every `TestRepo` because `tests/integration/repos/` is shared with Task2.
- Sandbox runs: `cargo test --lib -- security:: process_timeout mdm::` (346), `--test integration install_hooks_comprehensive` (50), `--test async_mode install_hooks` (3), `--test trust_kms_live` (2, skipped), clippy clean on the touched files. The full `cargo test` for a+b is the founder's run.

## Integration test impact
- IT-T20f-02: **FOUNDER** generates the KMS fixtures (TrackAI script), then reruns `cargo test --test trust_kms_live`. Blocking: first customer build.
- E20-08 and E20-09: founder reruns on the next installed build. E20-08: corrupt the cached rule, restart, expect the original digest, an `applied` acknowledgement and no refusal, with no manual step. E20-09: Cursor with an empty `.cursor/projects` completes on the first attempt.
- No macOS-privileged tests were added (the process-group test needs Unix, no root).

## Effort
Estimate 0.25× T6 (0.20× from the prompt plus the KMS script). Actual is about 0.30× T6: the KMS fixture script and the root-document export were not in the prompt, and the Cursor fixture was regenerated from the real Numbat binary.
