# Task9f3 handoff — managed hooks and Intel lifecycle

Branch: `task/Task9f3-intel-lifecycle-gitai`; base `origin/main` at
`42e4629ef` (Endpoint-fixes PR #29). Source prompt: TrackAI's
`Claude outputs/NEXT_CHAT_Task9f3-intel-lifecycle-codex_PROMPT.md`.

## At a glance

| Item | Status |
|---|---|
| Required attribution events | ✅ Engineering scope: ownership/status/upgrade fixes reviewed at `191f5e23f`; final founder full suite passed at `d201e083c`. Native package checks remain separate below. |
| Release smoke on both Macs | 🟡 Procedure written in `docs/task9-release-smoke.md`; neither device rerun. |
| Windows Graphite hygiene | 🟡 Windows CI excludes `graphite::*` and skips installing its CLI; hosted CI not run. |
| Intel IT-T9-02 | ⬜ Current package build and checkpoints 1–5 not rerun. |
| Jamf IT-T9-03 | ⬜ Deferred for discussion with the founder after the Intel lane; no procurement requested or prerequisites confirmed. |
| Review | ✅ Claude: ready to push at `191f5e23f`; full-suite condition satisfied at `d201e083c`. |

## Implemented interfaces

- `mdm::utils::is_git_ai_agent_checkpoint_command(command, agent) -> bool`:
  recognizes our direct commands, legacy argument-free checkpoint hooks and
  known guards. Another command merely mentioning GitAI is kept. Legacy
  unquoted paths with spaces are recognized only with an absolute/home/drive
  prefix, the expected executable basename and no quotes or shell expressions.
  The old Windows canonical prefix is also covered. Ambiguous custom shell
  wrappers are not reclaimed.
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

## Cross-agent review

Claude initially returned `fix first` on `c0865a89a`: legacy unquoted paths
with spaces were not recognized; add Codex TOML idempotency coverage and
history-based command cases. Fixed in `191f5e23f`. Rust 1.93.0 focused runs:
13 unit tests and the real Cursor install/upgrade/uninstall regression passed,
zero failures; formatting and lint passed. The tests cover POSIX and Windows
legacy spellings on the Intel test host; native Windows CI remains pending.

Claude re-reviewed `191f5e23f` without rerunning tests and returned **ready to
push**, conditional on the founder's full suite before merge. That condition
was satisfied by the founder at `d201e083c` on 2026-12-07; only this handoff
changed between the reviewed code and the tested HEAD.

Non-blocking limitation from review: legacy unquoted paths containing shell
metacharacters, including parentheses in `C:\Program Files (x86)\...`, are
not reclaimed. Current installs use the user's `.git-ai/bin`; newly generated
quoted paths support such characters. Do not loosen legacy ownership matching
to reclaim ambiguous shell expressions.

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
- **Final founder full gate, 2026-12-07, tested HEAD `d201e083c`, code
  `191f5e23f`, Rust 1.93.0:** every default Cargo test target and doctests
  passed. The full run had 6,133 passed / zero failed / 97 ignored across
  21 summaries; the separately run diagnostic added 1 passed / zero failed.
  Combined: **6,134 passed, zero failed, 97 ignored**. Library: 2,452 passed /
  1 ignored. Integration: 3,418 passed / 91 ignored / 1 filtered; the filtered
  diagnostic passed separately (18.08 s). The full integration target took
  1,814.51 s. Exact command: `task test CARGO_TEST_ARGS=--no-fail-fast
  EXTRA_TEST_BINARY_ARGS="--skip debug_diagnostics" TEST_THREADS=4`, followed
  by `task test CARGO_TEST_ARGS="--test integration"
  TEST_FILTER=debug_diagnostics TEST_THREADS=1`. Final logs:
  `target/task9f3-final-full-suite.log` and
  `target/task9f3-final-diagnostics.log`. No tests were rerun when recording
  this result; this subsequent change is documentation only.
- Formatting and `git diff --check` pass; workflow YAML parses. PowerShell
  execution/Windows hosted CI remain pending. Logs are local under
  `target/task9f3-{lint,full-suite,diagnostics}.log`; no tests were rerun while
  recording these founder results.
- Hosted CI is reported blocked by the lead/founder; the PR body records the
  local gates above. No hosted CI pass or native Windows pass is claimed.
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

No new IT IDs. Independent review and the final full Cargo gate are complete
for the fixed code. Push/PR/merge are founder-owned next steps. None of these
tests replaces the live package gates.

| ID / gate | Required evidence | Status / gating |
|---|---|---|
| IT-T9-02 / E20-06 | Exact Intel package, real reboot/login without manual daemon start, native Keychain, bootstrap, durable offline queue/restart, eligible update/rollback, rotation, revoke and cleanup including receipt removal. | ⬜ Not rerun; blocks current Intel lifecycle acceptance. |
| W62 / forwarder | Valid lease; server receipt checked by record ID; local forwarder state; finding from an agent at the enrolled lab root after an edit says `enrolled` with the expected repository ID. | ⬜ Not rerun; blocks W62 live acceptance. |
| IT-T9-03 | Confirmed Jamf Pro, APNs and enrolled test Mac, then phase 1. | ⬜ Pending prerequisite; blocks only the Jamf claim. |
| IT-T9-07 / RS-01–05 | Separate results on Intel and Apple Silicon, including eligible N-1. | ⬜ Not rerun; no two-device or Apple-Silicon claim. |

~~**FOUNDER:** run final Rust 1.93.0 lint and the full Cargo suite, with
`debug_diagnostics` separately as documented in the merged Endpoint-fixes
handoff. Blocking: this PR.~~ Passed 2026-12-07 at `c0865a89a`.

~~**FOUNDER:** independent cross-agent review against `origin/main`
(`42e4629ef`). Blocking: push/merge.~~ Claude accepted `191f5e23f` on
2026-12-07, conditional on the final full suite.

~~**FOUNDER:** run the complete Cargo suite on the fixed code, with
`debug_diagnostics` separately. Blocking: push/merge. The commands in the
founder gate select Rust 1.93.0 and the C locale, show live progress and retain
local logs.~~ Passed 2026-12-07 at `d201e083c`; the fixed source is `191f5e23f`.

**FOUNDER:** push, open the PR with this handoff as its body, run
`/Users/manishmahajan/AIProjects/TrackAI-v1/scripts/pr-preflight.sh
task/Task9f3-intel-lifecycle-gitai`, then merge with a merge commit. Blocking:
building the exact main acceptance package for IT-T9-02. If preflight finds
conflicts or new overlapping code, stop for rebase/verification before merge.

Use one founder gate at a time for live actions;
rotation/revoke still require scoped dry runs and explicit confirmation.

## Integration notes

`fleet cleanup` preserves ordinary GitAI data and the binary; attribution
uninstall is a separate explicit `uninstall-hooks` action. Check the files,
including other owners' values, rather than inferring absence from exit 0.
The package's Numbat agent map is separate from attribution adapters and is
unchanged. `transcript_sweep` is unchanged. The historical unsigned Numbat
reference is `b80672486b0e05b4eb13033b0546fddddde71c7792a6e1cceb9cd19240771667`
(`packaging/macos/IT_T20H02_EVIDENCE.md`). The founder's fresh reproducible build
with private side-by-side Go 1.26.9 / GOTOOLCHAIN=local matched exactly on
2026-12-07. The component is under
`target/task9-evidence/task9f3-preflight/numbat-build/`; no Endpoint installed.

Managed auto-update still uses `UnavailableVerifier` in the telemetry worker
and post-shutdown installer. IT-M9-01 therefore remains pending Task15 fleet
verification wiring; manual PKG update/rollback is a separate native gate.
Equal version strings also produce a managed-update no-op. No managed success
is inferred from replacing two debug packages both labelled 1.6.19.

The founder confirms a second Mac (Mac Mini) and administrator access; its
reported version/build needs checking before enrollment. Personal Apple
Account use for the development trial's APNs certificate is founder-approved;
Jamf tenant/APNs setup/enrollment are still pending, not passed.

## Effort

Initial estimate: 4–6 hours for hooks/docs/CI/full tests; another 2–3 hours
founder-assisted lifecycle. Actual remains open while merge and live gates
are pending. No final closeout or completed Task9 claim yet.
