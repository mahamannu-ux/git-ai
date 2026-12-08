# Task9f4b-P package preparation handoff

2026-12-08. Helper only; existing Task9f conversation remains lead.
Branch: `task/Task9f4b-package-prep-gitai`.
Base: `d846885b0c0381355b0fc4c8f67886ed98d00b2c` (fork main / PR #30).
Return the committed HEAD with this file to the lead through the founder.
No push, PR, merge, installer execution, installed Endpoint execution or key operation.

## Interface and implementation

```sh
packaging/macos/prepare-package.sh \
  --signing-mode adhoc \
  --binary /path/to/git-ai \
  --numbat-dir /path/to/numbat_v0.2.0-trackai.1_darwin_amd64 \
  --trust-dir /path/to/public-trust \
  --arch x64 --version 1.6.19 --output /path/to/new-endpoint.pkg
```

Existing packager inputs are supported, including optional `--debug-dev-pins`.
`developer-id` requires both existing Apple application/installer identity
selectors; optional application/installer Keychain selectors are documented.
Only explicit `--notarize --notary-profile NAME` submits to Apple using a
preexisting profile. No credential creation/import/export/discovery is added.

Ad-hoc signs both staged executables with `--options runtime`, stable distinct
identifiers and `--timestamp=none`. Ambient Apple identities do not activate
certificate signing or product-sign the PKG. Developer ID signs both with secure
timestamps and product-signs the installer. Missing identities, missing runtime,
wrong application authority, absent secure timestamps, command errors, non-Accepted
notary results, staple/validation errors and Gatekeeper failures stop publication.

Numbat's original pin is checked before copying/signing; its notices and unsigned
provenance digest survive. Source and signed component hashes are separate; the
existing Numbat checksum consumed by postinstall is recalculated. Archive contents
are signature-checked and compared with retained post-sign hashes. The package
identifier, empty/traversable payload and existing pre/postinstall, login-start,
agent map and public trust layout are reused. No installer script changes.

Outputs are new `.pkg` files outside caller input directories and staging.
Symlinks/existing paths are rejected; same-volume atomic publication rejects
racing destinations. Cleanup removes only uniquely created temporary directories.
Wrapper output is fixed statuses, mode, architecture, notarization state and
SHA-256 values. Underlying tool/certificate/account output stays suppressed.
Statuses distinguish `adhoc_hardened_unsigned_installer`,
`developer_id_not_notarized`, and `developer_id_notarized`.

Changed files:

- `packaging/macos/prepare-package.sh` — explicit orchestration and publication.
- `packaging/macos/build-pkg.sh` — internal component signing mode, owned staging,
  checksum/provenance preservation and post-archive inspection. Legacy unsigned
  and environment-driven release signing behavior retained.
- `packaging/macos/README.md` — new signing-wrapper section only.
- `packaging/tests/task9f4b_signing_test.py` — focused unit/native evidence.
- This handoff. No files outside the allowed ownership were edited.

## Verification

TDD: initial tests failed before the wrapper existed; new authority/timestamp
rejection tests also failed against the first implementation before those checks
were added. No existing contract test was edited.

| Command / evidence | Result |
|---|---|
| `/bin/bash -n packaging/macos/build-pkg.sh packaging/macos/prepare-package.sh` | Pass; host system Bash 3.2.57. |
| `python3 packaging/tests/task9f4b_signing_test.py` | 16 passed: 15 stub-tool control-flow unit tests and 1 native Intel fixture. |
| `CARGO_MANIFEST_DIR="$PWD" rustc +1.93.0 --edition=2024 --test packaging/tests/contract.rs -o target/task9f4b/packaging-contract` then `target/task9f4b/packaging-contract` | 5 existing packaging contract tests passed; dependency-free standalone compile, no Cargo/Endpoint build. |
| `git diff --check` | Pass. |

Unit evidence covers mode isolation, illegal/missing arguments, identities,
source immutability, both runtime signatures, separate hashes/provenance, matched
x64/arm64 inputs, wrong architecture/pin, output preservation (including a race),
legacy behavior, command/inspection failures, notary refusal, ticket failures and
Gatekeeper failure. Developer ID, notarization, product signing and Gatekeeper
results are **mocked unit evidence only**, using synthetic public selectors.

The native test compiles a tiny disposable C Mach-O fixture, uses actual Apple
codesign/pkgbuild/pkgutil/lipo/lsbom, checks both real ad-hoc runtime signatures,
absence of timestamp and installer signature, exact component/artifact hashes,
unchanged caller binaries, package identifier/version, empty payload, unchanged
installer scripts and trust copying. A byte change to either extracted binary
fails actual signature verification. The fixture is never executed or installed;
it is not the real GitAI/Numbat Endpoint. Temporary test artifacts are removed.

## Pending lead work and integration impact

- Full Rust 1.93 Cargo, lint and fmt gates: **pending founder scheduling before
  merge**. No competing full Cargo build was started.
- Lead diff review, then independent Task20/Claude packaging review: pending.
- Real Endpoint hardened-runtime lifecycle, agent/Note/TCC/Keychain/reboot checks
  on Intel and Apple Silicon: pending lead/founder. Arm64 unit evidence does not
  establish native Apple Silicon acceptance.
- Real Developer ID credentials/signing, notary submission/ticket, Gatekeeper and
  signed install/update/rotation/cleanup: deferred to authorized paid-pilot gate.
  Signed-to-signed Keychain-prompt acceptance is not established.
- No new integration-test ID. This prepares artifacts for IT-T9-02/03/07; none of
  those live gates is marked passed here. No tracker/status/conformance changes.

Effort: planned 0.10–0.18×T6; no T6-normalized measurement was taken. Scope remains
package preparation only; no trust/fleet, lifecycle, Jamf or expiry work added.
