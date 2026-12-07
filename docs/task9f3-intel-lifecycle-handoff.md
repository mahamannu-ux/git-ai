# Task9f3 handoff — managed hooks and Intel lifecycle

Branch: `task/Task9f3-intel-lifecycle-gitai`; base `origin/main` at
`42e4629ef` (Endpoint-fixes PR #29). Source prompt: TrackAI's
`Claude outputs/NEXT_CHAT_Task9f3-intel-lifecycle-codex_PROMPT.md`.

## At a glance

| Item | Status |
|---|---|
| Required attribution events | 🟡 Ownership, status and upgrade fixes implemented; founder full suite passed at `c0865a89a`; independent review pending. |
| Release smoke on both Macs | 🟡 Procedure written in `docs/task9-release-smoke.md`; neither device rerun. |
| Windows Graphite hygiene | 🟡 Windows CI excludes `graphite::*` and skips installing its CLI; hosted CI not run. |
| Intel IT-T9-02 | ⬜ Current package build and checkpoints 1–5 not rerun. |
| Jamf IT-T9-03 | ⬜ Deferred for discussion with the founder after the Intel lane; no procurement requested or prerequisites confirmed. |
| Review | ⬜ Independent cross-agent review pending. |

## Implemented interfaces

- `mdm::utils::is_git_ai_agent_checkpoint_command(command, agent) -> bool`:
  recognizes our direct commands, legacy argument-free checkpoint hooks and
  known guards. Another command merely mentioning GitAI is kept. Ambiguous
  custom shell wrappers and unquoted paths with spaces are not reclaimed.
- Claude status checks all three events, catch-all matcher, handler type and
  current binary. It no longer reports a missing PostToolUse or stale command
  as current. Install/uninstall match only Claude checkpoint commands.
- Cursor status requires all three events, one current command per event;
  upgrade deduplicates our commands and preserves other hooks in order.
- Codex install/uninstall preserves other owners' handlers, trust values and
  their enabled/disabled state. Position-indexed TOML trust keys move with
  retained handlers; the shared hooks feature stays when TOML or JSON hooks
  remain. PermissionRequest remains silent, guarded and limited to 5 seconds.
- Claude, Cursor and Codex quote executable paths, reusing the existing shell
  quoting helper. Antigravity's guarded commands and owner key are unchanged;
  an additional upgrade/idempotency/uninstall test checks Numbat preservation.
- `docs/task9-release-smoke.md`: per-device RS-01–05; exact artifact identity,
  hook coexistence, one real attributed commit per agent, N-1 rollback and
  return to N. N-1 ancestry must include Task13d (streams schema 5).

## Reuse / port from

No external port. Reused the existing installers, atomic writes, shell quoting,
guard strings, Codex trust hash/state format, TestRepo harness and lifecycle
procedure. The agent-kit component catalogue has no relevant hook installer
component; no catalogued component was ported. No dependency was added.

## Decisions and deviations

- The prompt explicitly permits CI-only Windows Graphite exclusion, so this
  takes that option instead of guessing a working Graphite version. Unix and
  local Graphite tests stay enabled.
- The requested event lists already existed on main; the production fixes
  address observed status/ownership defects rather than duplicate adapters.
- No `src/security/`, telemetry worker, uploads, packaging code, signed trust
  fixture, database, installed Endpoint, lease or enrollment was modified.
  The prompt's conditional Task20 review mailbox trigger is not reached by
  this file list. The normal independent cross-agent review is still required.
- Code changes must merge before the exact acceptance package is built from
  main. An unmerged candidate must never be recorded as a main artifact.
- TrackAI status-board rows will be updated on a separate TrackAI branch when
  current live results exist; no other agent's checkout was edited.

## Test coverage

- Tests were added first. Initial run: 3 failed / 1 passed, reproducing Claude's
  missing-PostToolUse status and Claude/Codex ownership errors. After the first
  fixes, 269 passed / 1 failed, exposing removal of another Codex owner's trust
  state. That failure was then fixed.
- Final focused MDM run: 274 passed, zero failed. CLI hook tests: 8 passed,
  zero failed. Script contracts: 21 passed; packaging: 5 passed; macOS
  conformance: 6 passed.
- Targeted CLI tests exercise real install/uninstall in TestRepo's isolated
  homes, including Cursor duplicate upgrade and another owner's command that
  mentions GitAI. Antigravity tests cover silent execution, missing binary,
  spaces, internal deadline and shared Numbat entry preservation. Numbat's
  coexistence entry is a stand-in; real installed coexistence remains live.
- **Founder full gate, 2026-12-07, code commit `c0865a89a`, Rust 1.93.0:**
  formatting and `task lint` passed. Full suite via `task test
  CARGO_TEST_ARGS=--no-fail-fast EXTRA_TEST_BINARY_ARGS="--skip debug_diagnostics"
  TEST_THREADS=4` passed every test binary with zero failures. Library:
  2,448 passed / 1 ignored. Integration: 3,417 passed / 91 ignored / 1 filtered;
  that filtered diagnostics test passed separately (1 passed, zero failed)
  with `TEST_THREADS=1`. Other binaries and doc tests also passed with zero
  failures; existing ignored tests were not promoted to passed.
- Formatting and `git diff --check` pass; workflow YAML parses. PowerShell
  execution/Windows hosted CI remain pending. Logs are local under
  `target/task9f3-{lint,full-suite,diagnostics}.log`; no tests were rerun while
  recording these founder results.
- The first script-contract run was 20 passed / 1 failed: macOS Perl/shasum
  aborted under this session's unsupported `C.UTF-8` locale. Running shasum
  directly reproduced the environment failure. All three contract binaries
  passed after setting `LC_ALL=C LC_CTYPE=C LANG=C`, without changing the test
  or package scripts. Use that locale for the founder's full gate too.
- Agent focused runs used installed stable Rust 1.100.0 and a copy-on-write
  copy of the existing build cache inside this worktree. The project toolchain
  1.93.0 was selected explicitly for the founder's passed lint/full-suite gate.
  Stable reports inherited `fetch_update` deprecation warnings in
  untouched daemon code; those files were not changed.

## Integration test impact

No new IT IDs. The full Cargo suite has passed; independent review still
blocks this GitAI merge. None of these tests replaces the live package gates.

| ID / gate | Required evidence | Status / gating |
|---|---|---|
| IT-T9-02 / E20-06 | Exact Intel package, real reboot/login without manual daemon start, native Keychain, bootstrap, durable offline queue/restart, eligible update/rollback, rotation, revoke and cleanup including receipt removal. | ⬜ Not rerun; blocks current Intel lifecycle acceptance. |
| W62 / forwarder | Valid lease; server receipt checked by record ID; local forwarder state; finding from an agent at the enrolled lab root after an edit says `enrolled` with the expected repository ID. | ⬜ Not rerun; blocks W62 live acceptance. |
| IT-T9-03 | Confirmed Jamf Pro, APNs and enrolled test Mac, then phase 1. | ⬜ Pending prerequisite; blocks only the Jamf claim. |
| IT-T9-07 / RS-01–05 | Separate results on Intel and Apple Silicon, including eligible N-1. | ⬜ Not rerun; no two-device or Apple-Silicon claim. |

~~**FOUNDER:** run final Rust 1.93.0 lint and the full Cargo suite, with
`debug_diagnostics` separately as documented in the merged Endpoint-fixes
handoff. Blocking: this PR.~~ Passed 2026-12-07 at `c0865a89a`.

**FOUNDER:** independent cross-agent review of this branch against
`origin/main` (`42e4629ef`). Blocking: push/merge. Code is at `c0865a89a`;
the following evidence update changes only this handoff. No test rerun is
needed for this documentation-only result recording.

Use one founder gate at a time for live actions;
rotation/revoke still require scoped dry runs and explicit confirmation.

## Integration notes

`fleet cleanup` preserves ordinary GitAI data and the binary; attribution
uninstall is a separate explicit `uninstall-hooks` action. Check the files,
including other owners' values, rather than inferring absence from exit 0.
The package's Numbat agent map is separate from attribution adapters and is
unchanged. `transcript_sweep` is unchanged. The historical unsigned Numbat
reference is `b80672486b0e05b4eb13033b0546fddddde71c7792a6e1cceb9cd19240771667`
(`packaging/macos/IT_T20H02_EVIDENCE.md`); a fresh reproducible build with
side-by-side Go 1.26.9 / GOTOOLCHAIN=local must match before packaging.

## Effort

Initial estimate: 4–6 hours for hooks/docs/CI/full tests; another 2–3 hours
founder-assisted lifecycle. Actual remains open while review and live gates
are pending. No final closeout or completed Task9 claim yet.
