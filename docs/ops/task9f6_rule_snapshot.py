#!/usr/bin/env python3
"""Read-only rule integrity summary; no signature/trust or daemon validation.

For Lead to run once in the affected account. Never prints rule contents,
identities, lease IDs, signed envelopes, credentials, or absolute paths.
"""
import argparse
import base64
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path


def read(path, limit=16 * 1024 * 1024):
    with path.open("rb") as stream:
        value = stream.read(limit + 1)
    if len(value) > limit:
        raise ValueError("size_limit")
    return value


def sha(value):
    return hashlib.sha256(value).hexdigest()


def metadata(path):
    try:
        info = path.lstat()
        return {"mtime_ns": info.st_mtime_ns, "inode": info.st_ino}
    except OSError:
        return None


def link(path):
    try:
        value = os.readlink(path)
        return value if re.fullmatch(r"placeholder|[0-9]+-[0-9a-f]{12}", value) else "unexpected_target"
    except OSError:
        return "missing_or_not_symlink"


def compare(root, manifest):
    if root.is_symlink() or not root.is_dir():
        return {"directory_present": False}
    matched = missing = mismatched = unsafe = 0
    expected = set()
    for agent, entry in manifest.items():
        for item in entry["files"]:
            relative = Path(agent) / item["path"]
            if relative.is_absolute() or ".." in relative.parts:
                unsafe += 1
                continue
            expected.add(relative.as_posix())
            path = root
            for part in relative.parts:
                path = path / part
                if path.is_symlink():
                    unsafe += 1
                    break
            else:
                try:
                    matched_hash = sha(read(path, 262144)) == item["sha256"]
                    matched += int(matched_hash)
                    mismatched += int(not matched_hash)
                except (OSError, ValueError):
                    missing += 1
    # os.walk does not follow directory symlinks. Do not emit private filenames.
    unexpected = 0
    for folder, dirs, files in os.walk(root, followlinks=False):
        for name in dirs + files:
            path = Path(folder) / name
            if path.is_symlink():
                unsafe += 1
            elif path.is_file() and path.relative_to(root).as_posix() not in expected:
                unexpected += 1
    return {"directory_present": True, "matched": matched, "missing": missing,
            "mismatched": mismatched, "unsafe": unsafe, "unexpected": unexpected,
            "exact_match": matched == len(expected) and not (missing or mismatched or unsafe or unexpected)}


def snapshot(directory):
    current = directory / "rules/current"
    before = read(directory / "state.json")
    target = link(current)
    result = {"captured_at": datetime.now(timezone.utc).isoformat(),
              "current_target": target, "current_metadata": metadata(current),
              "state_metadata": metadata(directory / "state.json"),
              "hooks_installed_metadata": metadata(directory / "hooks-installed-at"),
              "signature_validation": "not_performed"}
    state = json.loads(before)
    result["lease_windows"] = [{key: lease.get(key) for key in ("issued_at", "expires_at", "mode")}
                               for lease in state.get("accepted_leases", [])]
    signed = bytes(state.get("applied_bundle_bytes") or [])
    if signed:
        envelope = json.loads(signed)
        payload = base64.b64decode(envelope["payload"], validate=True)
        bundle = json.loads(payload)
        digest = sha(payload)
        result["cached_bundle_digest_matches_state"] = digest == state.get("applied_digest")
        epoch = bundle.get("epoch")
        result["cached_bundle_epoch_matches_state"] = epoch == state.get("applied_epoch")
        if isinstance(epoch, int) and epoch >= 0:
            version = f"{epoch}-{digest[:12]}"
            result["current_targets_cached_version"] = target == version
            result["cached_version"] = compare(directory / "rules" / version, bundle["agents"])
            if target not in ("unexpected_target", "missing_or_not_symlink"):
                result["current"] = compare(directory / "rules" / target, bundle["agents"])
    result["stable_during_read"] = before == read(directory / "state.json") and target == link(current)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(snapshot(args.security_dir), indent=2, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError) as error:
        # Exception messages can contain paths or input fragments.
        print(json.dumps({"snapshot_error": type(error).__name__}))
        raise SystemExit(1)
