# Per-release Endpoint smoke check

Owner: Task9. Run on the Intel Mac and the Apple Silicon Mac for every
Endpoint release. Record each Mac separately; an unavailable Mac is `pending
prerequisite`. This short check does not replace the full lifecycle when its
trigger applies.

## Release identity and rollback floor

Before changing either machine, record the exact GitAI source commit, package
architecture, package SHA-256, GitAI binary SHA-256, pinned Numbat SHA-256,
and the same identities for the retained N-1 package. Use the package flavour
names in [the registry](task9-endpoint-package-flavours.md). Development
packages remain labelled unsigned development evidence.

**Rollback floor: N-1 must be Task13d or later (streams schema 5).** Verify
that the source of N-1 contains the Task13d commit
`0ce291e9ff5eff9421e8b52f8f5889edee5f4f7e`:

```bash
git merge-base --is-ancestor 0ce291e9ff5eff9421e8b52f8f5889edee5f4f7e "$PREVIOUS_SOURCE_SHA"
```

Exit 0 is required. If the commit is unavailable, the check fails, or the
package cannot be tied to that source, stop: do not install it. The historical
1.6.16 backup in the lifecycle runbook is below this floor and must never be
used for this rollback. A version string alone does not prove the floor.

Build Numbat with the pinned Go 1.26.9 toolchain installed side-by-side and
`GOTOOLCHAIN=local`. Compare the rebuilt unsigned Numbat digest with the
previous pinned build. Do not silently accept a different digest or overwrite
the old artifact. Production code signing changes the bytes: retain both the
unsigned reproducible digest and the final signed package/component digests.

## Founder-run gates, one at a time

Follow [the evidence style](agents/EVIDENCE_TESTING_STYLE.md): explain the
gate, supply one bash block with exact paths and expected safe values, then
wait for its result. Resolve artifact paths and expected digests before
giving an install command; the table below is the procedure, not permission
to run a batch of live mutations.

| Gate | Action on each Mac | Required evidence |
|---|---|---|
| RS-01 | Inspect exact N and eligible N-1 artifacts; retain a metadata-only snapshot of other owners' hook entries locally. | Architecture matches; all expected SHA-256 values match; N-1 ancestry check exits 0. Signed/notarized checks are separate from unsigned debug mechanics. |
| RS-02 | Install or upgrade N using the reviewed package. Restart the Endpoint through the existing installed-binary route. | Installed binary digest matches N; durable queues, credentials and enrollment remain intact. No credential appears in commands or output. |
| RS-03 | Inspect attribution hooks and security hooks independently. Re-run install and verify idempotency. Compare other owners' entries semantically with RS-01. | All required attribution events below are present and current. Other owners' entries, including Numbat, are unchanged. A second install changes no hooks. |
| RS-04 | In a disposable enrolled lab repository, start each available agent at the repository root and make one small attributed commit per agent. | Git Note has that agent's exact family, session, model (or honest `unknown`) and expected AI line ranges. The expected counts are fixed from the small edit before running it. Missing agents stay pending; a simulated hook does not replace a real agent. |
| RS-05 | Install the retained, eligible N-1 package and restart; verify hooks, queue retention and one bounded delivery. Reinstall N and restart before closing the smoke. | Installed digest matches each selected artifact; queued IDs/bindings survive both transitions; an observed record is accepted once. Other owners' hooks survive rollback and re-upgrade. Final installed digest matches N. |

Keep local snapshots and safe summaries under `target/task9-evidence/`.
Never commit or paste raw hook configuration, telemetry, credentials,
customer content or device identity. A digest of the complete shared file is
not an ownership check: our entry is expected to change. Compare only the
other owners' entries, preserving their values and order.

### Attribution hook inventory

| Agent | Required events | Guard / ownership requirement |
|---|---|---|
| Claude | `PreToolUse`, `PostToolUse`, `Stop` | All events use the current binary and catch-all matcher; preserve other commands and matcher blocks. |
| Cursor | `preToolUse`, `postToolUse`, `stop` | All events use the current binary; preserve other hooks and unrelated events. |
| Antigravity | `PreToolUse`, `PostToolUse`, `Stop` under owner `git-ai` | Guarded, silent, successful even after a missing binary/crash; internal timeout finishes before the host timeout. Preserve `numbat` and every other top-level owner. |
| Codex | `PreToolUse`, `PermissionRequest`, `PostToolUse`, `Stop` | `PermissionRequest` is observe-only, silent and guarded with a 5-second host timeout. Check the configured TOML or JSON format and preserve other owners' entries. |

Leave `transcript_sweep` unchanged. The attribution inventory is independent
of `packaging/macos/agents.tsv`, which maps the pinned Numbat security agents;
adding an attribution adapter does not authorize inventing a Numbat agent.
Also check the existing agents in that security map and their shared files.

## When the full lifecycle is required

Rerun [IT-T9-02 checkpoints 1–5](task9-macos-conformance.md) when the installer,
MDM, packaging, or Endpoint security/delivery code changes. That includes
login-start registration, Keychain access, bootstrap, durable queues,
update/rollback, rotation, revocation and cleanup. Ordinary attribution-only
releases use RS-01–05 on both Macs.

For the Task9f3 build, the full lifecycle is required: MDM changes and merged
Endpoint fixes are in scope. Include a real reboot for E20-06, valid lease,
a server-received record checked by ID, local `forwarder_ack`, W62 `enrolled`
evidence after an agent edit at the lab root, and receipt absence after root
cleanup. Rotate/revoke only after a scope-specific dry run and founder
confirmation. Never use current protected enrollment as a disposable fixture.

Jamf IT-T9-03 remains `pending prerequisite` until the founder confirms Jamf
Pro, APNs and an enrolled test Mac. Neither a local install nor this smoke
establishes a Jamf, production-signing or two-device claim.

## Current evidence

Task9f3, 2026-12-07: procedure prepared; RS-01–05 on both Macs and the current
Intel full lifecycle are not rerun. Record per-device source/artifact
identities, literal safe results, and stop conditions as the founder runs each
gate. Any mismatch stops the next mutation and remains failed or pending;
do not repair enrollment, leases or database rows to make the gate green.
