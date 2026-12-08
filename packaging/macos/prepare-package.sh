#!/usr/bin/env bash
# Explicit development/Developer ID path. Never discovers or imports identities.
set -euo pipefail
export LC_ALL=C
export LANG=C

fail() { echo "package_error=$1" >&2; exit "${2:-1}"; }
trap 'echo "package_error=command_failed" >&2' ERR
usage() {
  echo 'usage: prepare-package.sh --signing-mode adhoc|developer-id --binary PATH --numbat-dir PATH --trust-dir PATH --arch x64|arm64 --version VERSION --output NEW.pkg [--debug-dev-pins] [--notarize --notary-profile NAME]' >&2
  exit 2
}
MODE=""
NOTARIZE=0
PROFILE=""
BINARY=""
NUMBAT=""
TRUST=""
ARCH=""
VERSION=""
OUTPUT=""
DEBUG=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --signing-mode|--notary-profile|--binary|--numbat-dir|--trust-dir|--arch|--version|--output)
      [ "$#" -ge 2 ] && [ -n "$2" ] || usage
      case "$2" in --*) usage ;; esac
      case "$1" in
        --signing-mode) MODE="$2" ;;
        --notary-profile) PROFILE="$2" ;;
        --binary) BINARY="$2" ;;
        --numbat-dir) NUMBAT="$2" ;;
        --trust-dir) TRUST="$2" ;;
        --arch) ARCH="$2" ;;
        --version) VERSION="$2" ;;
        --output) OUTPUT="$2" ;;
      esac
      shift 2 ;;
    --notarize) NOTARIZE=1; shift ;;
    --debug-dev-pins) DEBUG=1; shift ;;
    *) usage ;;
  esac
done
[ -n "$BINARY" ] && [ -n "$NUMBAT" ] && [ -n "$TRUST" ] && [ -n "$VERSION" ] && [ -n "$OUTPUT" ] || usage
case "$ARCH" in x64|arm64) ;; *) usage ;; esac
case "$VERSION" in *[!0-9A-Za-z._+-]*|[-.]* ) usage ;; esac
case "$MODE" in
  adhoc) [ "$NOTARIZE" -eq 0 ] && [ -z "$PROFILE" ] || fail invalid_notarization_arguments 2 ;;
  developer-id)
    [ -n "${APPLE_DEVELOPER_ID_APPLICATION_IDENTITY:-}" ] &&
      [ -n "${APPLE_DEVELOPER_ID_INSTALLER_IDENTITY:-}" ] || fail missing_signing_identity 2
    if [ "$NOTARIZE" -eq 1 ]; then
      [ -n "$PROFILE" ] || fail missing_notary_profile 2
    else
      [ -z "$PROFILE" ] || fail unused_notary_profile 2
    fi ;;
  *) usage ;;
esac

# No overwrite, directory removal, or output anywhere inside caller inputs or
# this checkout's staging area. Resolve symlinks and '..' before comparing.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUTPUT="$(python3 - "$OUTPUT" "$BINARY" "$NUMBAT" "$TRUST" "$ROOT/target/package" <<'PY'
import os, sys
out = os.path.realpath(sys.argv[1])
if os.path.lexists(sys.argv[1]) or not out.endswith('.pkg'):
    sys.exit(2)
for source in sys.argv[2:]:
    source = os.path.realpath(source)
    if out == source or out.startswith(source + os.sep):
        sys.exit(2)
print(out)
PY
)" || fail unsafe_output 2
mkdir -p "$(dirname "$OUTPUT")"
WORK="$(mktemp -d "$(dirname "$OUTPUT")/.task9f4b.XXXXXXXX")"
trap 'rm -rf "$WORK"' EXIT
PACKAGE="$WORK/endpoint.pkg"
args=(--binary "$BINARY" --numbat-dir "$NUMBAT" --trust-dir "$TRUST" --arch "$ARCH" --version "$VERSION" --output "$PACKAGE" --component-signing-mode "$MODE")
[ "$DEBUG" -eq 0 ] || args+=(--debug-dev-pins)
# Bound output; external tools may emit certificate/account information.
if ! bash "$ROOT/packaging/macos/build-pkg.sh" "${args[@]}" > "$WORK/build-status" 2>/dev/null; then
  fail build_failed
fi
if [ "$MODE" = developer-id ]; then
  pkgutil --check-signature "$PACKAGE" >/dev/null 2>&1 || fail installer_signature_failed
  if [ "$NOTARIZE" -eq 1 ]; then
    xcrun notarytool submit "$PACKAGE" --keychain-profile "$PROFILE" --wait --output-format json > "$WORK/notary-result.json" 2>/dev/null || fail notarization_failed
    python3 - "$WORK/notary-result.json" <<'PYJSON' || fail notarization_not_accepted
import json, sys
try:
    with open(sys.argv[1]) as f:
        accepted = json.load(f).get('status') == 'Accepted'
except (ValueError, OSError, AttributeError):
    accepted = False
sys.exit(0 if accepted else 1)
PYJSON
    xcrun stapler staple "$PACKAGE" >/dev/null 2>&1 || fail staple_failed
    xcrun stapler validate "$PACKAGE" >/dev/null 2>&1 || fail staple_validation_failed
    pkgutil --check-signature "$PACKAGE" >/dev/null 2>&1 || fail installer_signature_failed
    spctl --assess --type install "$PACKAGE" >/dev/null 2>&1 || fail gatekeeper_installer_failed
    pkgutil --expand "$PACKAGE" "$WORK/assessment" >/dev/null 2>&1 || fail expansion_failed
    for component in git-ai numbat; do
      spctl --assess --type execute "$WORK/assessment/Scripts/$component" >/dev/null 2>&1 || fail gatekeeper_component_failed
    done
    STATUS=developer_id_notarized
    NOTARY=accepted_stapled_validated
  else
    STATUS=developer_id_not_notarized
    NOTARY=not_run
  fi
else
  STATUS=adhoc_hardened_unsigned_installer
  NOTARY=not_run
fi
SHA="$(shasum -a 256 "$PACKAGE" | awk '{print $1}')"
# Same-volume hard link publishes atomically and fails if another caller has
# created the destination meanwhile. Cleanup only removes our own temp path.
python3 - "$PACKAGE" "$OUTPUT" <<'PYPUBLISH' || fail output_publish_failed
import os, sys
try:
    os.link(sys.argv[1], sys.argv[2])
except OSError:
    sys.exit(1)
PYPUBLISH
awk '/^(source_git_ai|source_numbat|packaged_git_ai|packaged_numbat)_sha256=[0-9a-f]+$/ {print}' "$WORK/build-status"
printf 'package_status=%s\nsigning_mode=%s\narchitecture=%s\nnotarization=%s\nartifact_sha256=%s\n' "$STATUS" "$MODE" "$ARCH" "$NOTARY" "$SHA"
