# Task20-endpoint-fixes-a handoff (GitAI)

Branch `task/Task20-endpoint-fixes-a-gitai`, base `task/Task17-upstream-sync-gitai` @ `4b0199fd5`.
Session a of the Task20 Endpoint fixes: delivery, health and login start (a1–a4). Monitor-only; nothing here prevents anything.

## At a glance

| # | Item | Status |
|---|---|---|
| a1 | Login start after reboot (E20-06) | 🟡 unit/fake test passes; founder reboot check pending |
| a2 | Parked records: one revival, final state for refused rows | ✅ unit tests (sandbox) |
| a3 | `forwarder_ack` states `ok` / `idle` / `backlog` / `failed` | ✅ unit tests; 🟡 TrackAI display mapping is a separate session |
| a4 | Keychain denial backoff | ✅ unit tests; 🟡 founder check with an unsigned debug build |

## What changed

### a1 Login start (E20-06)
- `packaging/macos/scripts/postinstall:14,106-107`: the package copies `install-login-start.sh` to `/Library/Application Support/TrackAI/Endpoint/bin/` (root-owned, 0755) and runs `install --bin ~/.git-ai/bin/git-ai --no-start` as the **console user**. The LaunchAgent `com.usegitai.bg` loads at the next login. The running daemon is left alone (no `bootstrap`). If registration fails, the install fails. The package also fails before changing anything if the script is missing (`:23`).
- `packaging/macos/build-pkg.sh`: stages `mdm/macos/install-login-start.sh` into the package scripts.
- `mdm/macos/cleanup-endpoint.sh:96-104,144`: uses its sibling script, or falls back to the package copy, so the registration is still removed when MDM ships the cleanup wrapper on its own.
- `mdm/README.md`: documents the package behaviour and how MDM registers other users (one `su - <user>` line).

### a2 Parked records
- `src/security/delivery_queue.rs:19` `UNREACHABLE_CODES` = `transport`, `server_unavailable`, `SECURITY_V2_RATE_LIMITED`.
- `mark_retry` (`:509`): when attempts run out (`MAX_ATTEMPTS = 6`, unchanged), a row that failed on an unreachable server **parks**. Any other row (`SECURITY_V2_LEASE_REQUIRED`, `invalid_response`) reaches its **final state**: it is deleted, counted as `exhausted:<code>` in `security_shipper_counters`, and a Numbat row records a refusal, so health shows `failed`.
- `revive_unreachable_parked` (`:223`): called in `src/security/delivery.rs:214` after any batch gets a valid result envelope, which proves the server is reachable. Parked unreachable rows get **one** more full retry cycle (`revived` column, set once), with `next_retry_at = queued_at`, so they keep their original order. A row that parks again stays parked as a reported backlog. It is not deleted.
- 5xx responses now retry as `server_unavailable`. They used to be labelled `SECURITY_V2_LEASE_REQUIRED` (`delivery.rs:161`).
- **Behaviour change (credential paused only):** while native credential reads are paused after a Keychain denial (a4), the routed rows are released in place (`release`): no attempt is counted, nothing is sent, and a delivery failure is recorded. A credential that is really gone (missing, retired or rotated key) stays final as before (`terminal:credential_unavailable`), so a dead route never blocks the head of the queue. The resolver now returns `Result<String, CredentialMiss>` (`Paused` / `Unavailable`).
- **Upgrade migration** (`settle_legacy_parked_rows`), run once when the `revived` column is added. Rows parked by older builds as `SECURITY_V2_LEASE_REQUIRED` cannot be told apart from 5xx, so they are relabelled `server_unavailable` and get the one revival. Rows parked as `invalid_response` are finalized and counted as `exhausted:legacy_parked`. Adding the column tolerates a concurrent open by the daemon and `git-ai fleet`.
- Schema: the columns `security_record_queue.revived` and `security_health_metadata.last_failure_at` are added in place on open (`add_column_if_missing`). Queue order (`next_retry_at, id`) and record IDs are unchanged.

### a3 `forwarder_ack` states
- `src/security/health.rs:80` `ForwarderAckState`, `:109` `forwarder_ack_state`:
  - `ok`: a Numbat row was acknowledged in the last 24 h and no row has failed since.
  - `idle`: nothing is waiting and nothing was acknowledged in the last 24 h.
  - `backlog { rows }`: newer rows were acknowledged in the last 24 h, but rows older than 24 h, or rows that failed before, are still queued or parked.
  - `failed`: a refusal or failed attempt came after the last acknowledgement while rows wait, or old rows wait with no acknowledgement in the last 24 h.
  - A row that has never been tried (queued since the last flush) does not count as undelivered. Every row that failed at least once, or has waited over 24 h, does. So the state is never `ok` while undelivered rows exist, and `backlog` always carries the count of those rows.
- The upload contract (`docs/contracts/security-v2`, frozen) allows only `ok`/`failed`/`unavailable`, so `wire_value` (`:100`) maps `ok→ok`, `idle→unavailable`, `backlog→failed`, `failed→failed`. The uploaded `security_status` payload gains no new field.
- The local view is `git-ai fleet security status` (`src/commands/fleet.rs:51`). It prints `fleet_security_forwarder state=<state> undelivered=<n> parked=<n>`. It is never logged or uploaded.

**For the Task20 lead (TrackAI, separate session):**

```text
Endpoint local state   uploaded forwarder_ack   Coverage text today        Suggested Coverage text
ok                     ok                       Forwarder: ok              Forwarder: delivering
idle                   unavailable              Forwarder: unavailable     Forwarder: idle (nothing to forward yet)
backlog                failed                   Forwarder: failed          Forwarder: N older records waiting (newer delivered)
failed                 failed                   Forwarder: failed          Forwarder: delivery failing
```

Showing `idle` and `backlog` in TrackAI needs a security-v2 contract widening: either a new `healthState` value or an optional `forwarder_backlog_rows` count. Until then TrackAI cannot tell backlog from failed.

### a4 Keychain denial backoff
- `src/auth/machine_credentials.rs:155-235`: `NativeMachineCredentialStore::load` goes through `load_with_backoff`. A `Locked` read (denied, cancelled, locked or no interaction) pauses native reads for 30 s, doubling to 15 minutes while reads keep failing. A successful read resets the pause. During the pause callers get `Locked` without touching the Keychain, so there is no new prompt. `Missing`, `Corrupt` and `Unsupported` do not pause, because they come back without a prompt.
- Reporting is local. The security flush records a delivery failure, so `forwarder_ack` is `failed` and `git-ai fleet security status` shows it. The pause line (`reason="credential_unavailable" backoff_secs=<n>`) is logged at debug level only, because info lines reach the uploaded daemon log.
- The pause is shared by every key, and the lock is held during the read on purpose: two workers must never raise two prompts at once. A worker that needs the store while a prompt is open waits for that answer.
- The pause is per process: `git-ai bg restart` or any new CLI process tries at once. The six-step tick (`run_security_shipper_tick_with`, `src/daemon/telemetry_worker.rs:506`) and its test are untouched. The backoff covers every caller: policy refresh, inventory, flush and metrics delivery.

## Deviations
- a3: the four states are local only, because the contract is frozen (see the table above).
- a2: a row that parks again after its one revival stays parked and is reported as backlog. It is not deleted. Dropping findings after a long outage is a product decision for the Task20 lead.
- a4: the backoff lives in the credential store rather than the security tick. That way one locked Keychain pauses every reader, and the tick order stays as it was.

## Known limitations
- a1 covers only the console user at install time. Other accounts need the MDM line in `mdm/README.md`.
- The pause state is in memory. `fleet security status` shows the resulting `failed` forwarder state, not the pause timer.

## Test coverage
- `tests/mdm_scripts.rs`: `macos_postinstall_registers_login_start_for_the_console_user` (macOS only; the real postinstall and `install-login-start.sh` with fake `su`/`install`/`chown`/`stat`/`id`/`dscl`/`launchctl`; the host's own registration is never touched) and `macos_package_ships_login_start_and_cleanup_falls_back_to_it`.
- `src/security/delivery.rs`: `retired_credential_route_is_final_and_never_blocks_newer_rows`, `paused_credential_sends_nothing_and_keeps_rows_in_place`, `transport_parked_rows_get_one_revival_cycle_after_the_server_returns`, `a_revived_row_that_parks_again_stays_as_reported_backlog`, `rows_refused_until_attempts_run_out_reach_a_counted_final_state`, `server_errors_park_as_unreachable_not_as_lease_required`.
- `src/security/delivery_queue.rs`: `existing_queue_gains_revival_and_failure_columns_without_losing_rows` (including the legacy parked-row migration).
- `src/security/health.rs`: `forwarder_states_are_distinct_and_never_ok_with_undelivered_rows`.
- `src/auth/machine_credentials.rs`: `denied_reads_back_off_doubling_to_fifteen_minutes_and_reset_on_success`, `missing_and_corrupt_reads_do_not_pause_the_store`.
- Review: an independent review subagent found one must-fix (retired-key rows blocking the queue head) and five should-fixes. All are fixed in the last commit except the held-lock trade-off, which is documented above.
- Sandbox runs: `cargo test --lib security:: auth::machine_credentials` (82 passed), `--test mdm_scripts` (21), `--test packaging_contract` (5), `--lib metrics::delivery` (12), clippy clean on the touched files. The full `cargo test` (about an hour on the Intel Mac) is the founder's run.

## Integration test impact
- E20-06 login start: **FOUNDER** reboot check on the next installed build. Blocks the E20-06 row.
- No new `IT-` IDs. No macOS-privileged tests were added: the postinstall test needs macOS but no root, Keychain or launchd.

## Effort
Estimate 0.20× T6 (from the prompt). Actual is about 0.20× T6. The time went mostly to the contract check for a3 and to designing the fake-based postinstall test.
