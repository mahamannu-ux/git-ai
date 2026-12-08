# TrackAI Endpoint macOS package

`build-pkg.sh` packages a GitAI binary and one Task20b `darwin` Numbat build for the selected architecture. It needs the Task20b output directory containing `numbat`, `LICENSE`, `THIRD_PARTY_LICENSES.txt`, and `PROVENANCE.txt`; the parent directory must contain `SHA256SUMS`. It also needs a trust directory containing `root.json` and any `keyset-<scope>.json` files. The build copies these documents; it does not fetch or generate keys.

```sh
packaging/macos/build-pkg.sh \
  --binary target/debug/git-ai \
  --numbat-dir packaging/numbat/out/numbat_v0.2.0-trackai.1_darwin_amd64 \
  --trust-dir /path/to/trust-documents \
  --arch x64 --version 1.6.19 --output /path/to/trackai-endpoint.pkg
```

For the disposable Task20h Intel Mac run, add `--debug-dev-pins` and put Task20g's `dev-pins.json` in the trust directory. That file is deliberately absent from normal release packages. The release code has no production trust-root pins until Task15n supplies them, so a release package stays off even if trust documents are present.

The release workflow builds the audited Numbat pin for `darwin/arm64` and `darwin/amd64`, then produces separate Apple Silicon and Intel PKGs. It checks the unsigned reproducible SHA-256, signs the copied Numbat binary with Developer ID Application, records the unsigned digest in packaged `PROVENANCE.txt`, and writes the signed digest to the package `SHA256SUMS`. The `release` GitHub environment must provide `TRACKAI_SECURITY_TRUST_DOCUMENTS_B64`: single-line base64 of a gzip tar archive with flat `root.json` and optional `keyset-<scope>.json` entries. The workflow rejects missing or malformed documents and never adds `dev-pins.json` to a release package. The founder supplies this environment secret; the archive contents are never printed by the workflow. The hosted macOS runner checks both package payloads and installs the Apple Silicon one only when a normal console user exists. The live install and agent checks remain IT-T20h-01 on the founder's Mac.

Postinstall verifies the bundled Numbat binary against the package SHA-256 entry before installing hooks. It installs Numbat root-owned at `/Library/Application Support/TrackAI/Endpoint/bin/numbat`, with the license and provenance files alongside it. Trust documents go in the logged-in user's `~/.git-ai/internal/security/trust/` before the first policy refresh. The package checks the pinned built-in rule IDs, then writes the never-matching `placeholder.yaml` and disabled overrides for all 51 built-in rules into each source-agent folder. `rules/current` points at this safe folder until a verified bundle is applied. `agents.tsv` is the single Numbat-to-bundle name map used by the installer and Endpoint.

Managed hooks monitor Claude Code, Codex, Cursor, Gemini CLI, and Copilot CLI. They use `--emit all --content preview --output file`, load `$HOME/.git-ai/internal/security/rules/current/<source-agent>`, and append to `$HOME/.numbat/records.ndjson`. Built-in rules are disabled by the placeholder overrides while monitoring is off. A signed compact bundle supplies the active overrides while monitoring is on. The Endpoint shipper reads the same file. When TrackAI monitoring is off, Numbat **continues writing local action previews** to the developer's file; the Endpoint drops them from upload. Task20e rotates that file daily and deletes old rotations after seven days. It does not truncate the active file as records are consumed, so a busy day can make it large.

Managed hooks apply to every account on the Mac. An account without TrackAI enrollment has no rules folder: Numbat fails open (exit 0), and its `~/.numbat` file may appear in that account. Trust documents from an earlier install remain after an upgrade in this phase.

For complete offboarding, MDM runs `mdm/macos/cleanup-endpoint.sh --dry-run --user NAME` and then `--apply --user NAME` as root. Cleanup uninstalls all five managed hooks before removing Numbat and `~/.git-ai/internal/security/`; if any hook cannot be removed, it retains the binary and rules and reports an incomplete cleanup. The developer's `~/.numbat/` stays in place and is named in the output.

The first founder Intel Mac run is recorded in [IT_T20H01_EVIDENCE.md](IT_T20H01_EVIDENCE.md). Root cleanup from the main console reported the guest credential as `locked` after removing hooks, Numbat and security state; it returned nonzero and retained the guest bootstrap file. Running `git-ai fleet cleanup --apply` from the guest's console session deleted the credential and bootstrap file. Unattended MDM cleanup with a locked guest Keychain still needs its own Task9 check.

The Endpoint's hourly status records report Numbat version, configured managed hooks, active bundle digest and lease, and the last local file-write time. A hook is marked wired only when Numbat's managed `hook status` reports `installed`. The effective agent view remains `unavailable` in phase 1 and is checked by hand. `local_record` is `ok` after the tail commits a well-formed Numbat record timestamped after hook installation within 24 hours; it is `failed` when recent lines were rejected and no such valid record exists, otherwise `unavailable`. `forwarder_ack` is `ok` after a recent valid 2xx response for an upload holding Numbat-derived records; a terminal refusal or a Numbat queue row older than 24 hours makes it `failed`, otherwise it is `unavailable`. The queue retains only timestamps and a refusal code for these checks. Monitor evidence does not prove prevention.

## Explicit signing preparation wrapper

`prepare-package.sh` reuses this packager and its unchanged installer scripts,
package identifier (`com.git-ai.git-ai`), empty payload and trust-document layout.
It requires an explicit mode; `build-pkg.sh` callers retain their existing
unsigned/release behavior. Nothing here installs a package or runs the Endpoint.

```sh
packaging/macos/prepare-package.sh \
  --signing-mode adhoc \
  --binary /path/to/git-ai \
  --numbat-dir /path/to/numbat_v0.2.0-trackai.1_darwin_amd64 \
  --trust-dir /path/to/public-trust \
  --arch x64 --version 1.6.19 \
  --output /path/to/trackai-endpoint-macos-x64-adhoc.pkg
```

Use `arm64` with matching thin arm64 binaries and a `numbat_*_darwin_arm64`
directory. Both modes validate the original Numbat checksum, copy inputs into
owned temporary staging, sign **both** staged Mach-O executables with hardened
runtime, verify signatures/runtime flags, and inspect the actual PKG archive.
Input binaries, notices and public trust documents are not modified. Identifiers
are stable across both modes: `com.trackai.endpoint.git-ai` and
`com.trackai.endpoint.numbat`. No entitlements are added.

| Mode / option | Artifact and fixed `package_status` |
|---|---|
| `--signing-mode adhoc` | Unsigned installer containing ad-hoc hardened-runtime executables; `adhoc_hardened_unsigned_installer`. No secure timestamp/notary request, certificate, installer signing or Gatekeeper claim. Ambient Apple identity/Keychain settings are ignored. |
| `--signing-mode developer-id` | Developer ID Application signing of both executables with secure timestamps, plus Developer ID Installer signing; `developer_id_not_notarized`. Reports `notarization=not_run`; not ready for production distribution. |
| Developer ID plus `--notarize --notary-profile NAME` | Requires an explicitly accepted notary result, ticket staple/validation, installer signature inspection and Gatekeeper installer/component assessments; `developer_id_notarized` only after all checks pass. |

Developer ID mode requires caller-supplied, preexisting
`APPLE_DEVELOPER_ID_APPLICATION_IDENTITY` and
`APPLE_DEVELOPER_ID_INSTALLER_IDENTITY`. An explicit `APPLE_APPLICATION_KEYCHAIN`
selects the application signing Keychain; optional `APPLE_INSTALLER_KEYCHAIN`
selects the installer signing Keychain. These are selectors only. The script
does not enumerate identities, import certificates or create a notary profile.
Notarization uses only the preexisting `--notary-profile` selector, never a
password/API credential. Ad-hoc mode rejects notarization/profile arguments
before signing. Developer ID mode without `--notarize` makes no submission.
Real Developer ID/notary/Gatekeeper acceptance is a separate founder-run gate.

Output must be a new `.pkg` path outside the input directories and packaging
staging area. Existing files, symlinks and directories are rejected; paths with
spaces are supported. Publication is atomic and never overwrites another result.
Temporary directories are uniquely owned and removed after success/failure.
Do not use shell tracing with signing commands. Tool/certificate/account output
is suppressed; the wrapper emits fixed status/error tokens, signing mode,
architecture, actual notarization state and SHA-256 values only. Exit 0 means the
selected artifact checks passed; exit 2 means argument/output validation failed;
other nonzero exits mean a build/tool/inspection step failed. Failures publish
no artifact and print no `package_status` success line.

`source_git_ai_sha256` and `source_numbat_sha256` identify the pre-sign staged
inputs (the GitAI input may already carry a signature); `packaged_git_ai_sha256` and `packaged_numbat_sha256` identify signed
archive contents. `artifact_sha256` identifies the final PKG (after stapling when
requested). Explicit modes also include `SOURCE-SHA256SUMS` and
`COMPONENT-SHA256SUMS` under Scripts. Existing `SHA256SUMS` still carries the
packaged Numbat digest required by postinstall, and `PROVENANCE.txt` retains its
unsigned reproducibility digest and all original notices. The internal
`--component-signing-mode` packager argument is for the wrapper; use the wrapper
for its validation, notarization, safe publication and status interface.

Run non-installing focused checks with:

```sh
/bin/bash -n packaging/macos/build-pkg.sh packaging/macos/prepare-package.sh
python3 packaging/tests/task9f4b_signing_test.py
```

Control-flow/Developer ID/notary tests use stub tools and synthetic selectors.
The native test uses real Apple tools and a tiny disposable C Mach-O fixture;
it creates/expands a PKG, verifies runtime signatures and rejects binary tampering.
It never installs or executes a packaged binary. This proves the packaging
pipeline only. Real Endpoint runtime/TCC/Keychain/reboot/agent behavior on both
Macs, signed-to-signed no-prompt updates, and production distribution remain
separate lead-owned gates.
