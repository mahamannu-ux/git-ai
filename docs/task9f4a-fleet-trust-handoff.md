# Task9f4a Endpoint trust wiring handoff

Branch `task/Task9f4a-fleet-trust-gitai`, base fork `origin/main` at
`d846885b0c0381355b0fc4c8f67886ed98d00b2c`. Companion TrackAI branch:
`task/Task9f4a-fleet-trust` (base `8347d5f0`). Date: 2026-12-08.

## At a glance

| Item | Status |
|---|---|
| Task15 fleet/release verification, retained proof and replay rules | 🟡 implemented; native/independent review pending |
| Focused fleet tests | ✅ 44 passed with Rust 1.93/default features |
| Delivery/bootstrap regression tests | ✅ 12 passed |
| Existing live-KMS public fixtures | ✅ 2 passed: actual Rust encoding/low-S compatibility |
| `task lint`, `cargo fmt -- --check` | ✅ passed |
| Full Cargo gate | ⬜ founder-owned, before merge |
| IT-M9-01 / managed native cycle | ⬜ not claimed by these unit tests |

## Implemented interfaces

- `src/fleet/signed.rs`: Task15ConfigurationVerifier reuses the existing
  `FileTrustVerifier`/`src/trust/`; checks canonical closed DSSE payloads,
  purpose/audience, machine/tenant, root floors, signature, issue/expiry times
  and exact separately signed release tuple.
- `fleet/trust-state.json`: own atomically persisted trust-document/time floors,
  merged with stronger security snapshot floors. Does not rewrite security state.
  Verified release facts advance the root floor even when the fleet key is revoked.
- Fleet parser retains exact outer bytes and digest; frozen inner body unchanged.
  Signed commands require monotonic epochs; an older retained command cannot
  execute rollback. New higher epoch may select older eligible software.
- Same ID/epoch refresh requires stable content and nonregressing authorization
  time. v3 lease references renew separately. No reinstall for unchanged version.
- Delivery bootstrap optional top-level `machine_id`; missing/ambiguous identity
  stays unavailable for managed trust without breaking legacy delivery.
- Daemon requests `?format=dsse-v1`, reauthorizes at activation, staging and
  post-shutdown execution against current trust files.
- Managed staging pins script and platform GitAI binary to signed SHA256SUMS,
  bounds downloads, rechecks staged hashes, and passes the verified local binary
  through `GIT_AI_LOCAL_BINARY` to the existing Unix installer.

Exact transport: companion `docs/task9f4a-fleet-transport.md`.

## Reuse / port from

Uses Task20c/20f's existing file-backed Task15 verifier and root documents,
existing upgrade checksum helpers/installer and fleet atomic persistence.
No algorithm, hierarchy, `src/trust/`, `src/security/`, packaging script,
critical trace2 ingestion path or attribution semantics changed. The new public
synthetic vectors are generated with TrackAI's existing Task15 signer, not a
second Rust signing implementation. No new SushiCorp port.

## Founder-approved decisions / deviations

Same conversation leads both repos; separate branches and review checkpoints.
Existing Task15n test chain only; real production keys/pins remain Task14-owned.
Apple signing remains deferred to paid-pilot commitment. E20-07 uses a real
12-hour signed test lease without clock changes; production 72-hour default
unchanged, full-duration soak explicitly deferred.

The signed wrapper preserves frozen contracts. Inspecting transitive installer
inputs found the old script-only check could download an unpinned binary;
managed installation now consumes a separately verified local binary instead.

## Known limitations

- This is a user GitAI component update, not combined Endpoint PKG, Numbat or
  root-owned receipt update. Jamf handles that package lane.
- Verified local-file handoff is unavailable on Windows because its current
  runner detaches; Task9g must acknowledge staging lifetime before enabling it.
  Existing interactive Windows upgrades are unchanged. No Windows live claim.
- Both native cycle versions must contain 4a and have distinct real versions;
  old 42e4629 manual-swap baseline cannot restore itself automatically.
- KMS-signed fleet/release live artifacts, exact native installed digest, queued
  delivery preservation and full package behavior remain founder gates.
- Production root pin provisioning remains required. Debug dev pins remain
  debug-only. No native machine was enrolled, changed or restarted here.

## Test coverage

44 fleet tests cover signed acceptance/restart, machine/tenant/purpose/tamper,
expiry, same-epoch mutation/replay, higher-epoch deliberate rollback, v3 lease
refresh, revoked root preventing download and rollback of trust facts,
manifest/binary corruption before download completion and after staging,
post-shutdown reauthorization, install failure and retry, and legacy behavior.
Real P-256/file-backed trust uses synthetic public Node-generated fixtures.
Fake network/install effects are injected; these are engineering evidence.
Existing two Task15n KMS tests independently verify actual public policy/lease
fixtures, including DER/raw and high-/low-S compatibility; they do not prove
new fleet/release live signing.

Twelve existing metrics-delivery tests pass with the optional bootstrap change.
All-target Clippy (`task lint`) and format check pass on Rust 1.93. No full
Cargo result is claimed until the founder runs the following batch.

## Integration test impact

**FOUNDER:** blocking before GitAI merge: run the exact final candidate full
Cargo suite on the host, with diagnostics separately as previously approved.
This does not install the Endpoint or need account switching.

```bash
cd /Users/manishmahajan/AIProjects/TrackAI-wt/Task9f4a-fleet-trust-gitai
python3 target/task9f4a-full-gate.py
```

The lead prepares this ignored helper for the committed candidate. It checks
source/branch and clean tracked state, runs lint/format, full `task test` with
only `debug_diagnostics::` split out, then that diagnostics test serially;
logs stay in `target/task9f4a-full-gate/`. It reports each gate and the final
`full_gate=passed` only after all subprocesses exit successfully.

| Gate | Status | Blocks |
|---|---|---|
| Full Cargo + separate diagnostics | ⬜ founder run | GitAI code merge |
| Claude/Task20 signing/trust/fleet review | ⬜ independent review | Both code merges |
| IT-M9-01 native negative cases + KMS | 🟡 real unit negatives pass; native pending | Managed-update claim |
| Intel signed-config N → N−1 → N | ⬜ eligible releases/artifact preview first | 4a native checkpoint and ring rollout |

No new integration ID; IT-M9-01 is updated in the companion TrackAI registry.
Packaging helper proceeds independently. Review may start while the founder
runs the full suite. Release publication and native installation wait for the
review checkpoint and a concrete founder-approved artifact plan.

## Integration notes

Merge dependency: companion server transport/proof producer, then Endpoint
consumer (separate reviewed PRs, merge commits). Record exact merge SHAs before
building candidate native releases. Preserve accepted 9f3 docs when merging
its separate evidence branch. Do not describe manual package swapping as a
managed update or infer a production pin from debug fixture acceptance.

## Effort

Budget: Endpoint 0.20–0.35× T6 plus server 0.15–0.25× T6. Precise actual
T6/time unavailable. Cross-language proof persistence, renewable references,
release/operator separation and transitive binary integrity were the main
implementation work. Founder/native gates and review remain separate.
