# IT-T8e2b-01 — one self-enrolled Mac

**Status: ⬜ founder live pending. Blocking: Task8e2b live acceptance.** Unit and
CLI tests do not establish this gate. Run only as `trackaimdmtest` on the Intel
Mac. This helper has not been executed against a live Endpoint by the agent.

The Pilot lead first supplies a **local synthetic TrackAI stack** with Task8e2a
at `b2cdf689e933c0731c4c4cd48a587a997dd04efc` or its reviewed successor, a real
frontend enrollment page, a signed-in developer and an administrator, and the
tenant's machine self-enrollment enabled. Its disposable database must be started
through TrackAI's `scripts/it-db.sh`; the lead owns stack startup and its lifetime.
No fixed API port is assumed. Keep that stack running through the hourly refresh.
Do not run these commands against a hosted customer or a real repository.

Build in the Task8e2b checkout before switching accounts:

```bash
cd /Users/manishmahajan/AIProjects/TrackAI-wt/Task8e2b-machine-enroll-gitai
task8e2b_toolchain_bin="$(dirname "$(rustup which --toolchain 1.93.0 cargo)")"
env PATH="$task8e2b_toolchain_bin:$PATH" cargo build --features test-support
```

In the **test account**, run the following sequence. The first approval opens the
browser and waits up to ten minutes. Approve as the synthetic developer. Do not
grant repositories until `enrolled_empty=passed` and
`isolated_daemon_database=passed` have appeared. The helper uses only the debug
binary from this checkout; it never installs it, changes hooks globally or stops
the installed daemon. Native Keychain access is to the test account's Keychain.

```bash
cd /Users/manishmahajan/AIProjects/TrackAI-wt/Task8e2b-machine-enroll-gitai
# Must print trackaimdmtest. The helper also refuses any other account.
id -un
printf 'Local API origin from the lead (http://localhost:<port>): '
read -r TASK8E2B_SERVER
python3 scripts/lab/task8e2b/live.py enroll --server "$TASK8E2B_SERVER"
# Expected: user code, approval URL, machine/domain/key IDs, repositories=0,
# enroll=complete, then enrolled_empty=passed. Secrets are never copied.
python3 scripts/lab/task8e2b/live.py start
# Expected: isolated_daemon_database=passed (verified with lsof on the child PID).
printf 'As admin, grant ONE synthetic repository to the printed machine in Repository access. Press Enter after granting: '
read -r TASK8E2B_CONTINUE
python3 scripts/lab/task8e2b/live.py wait-grant
# Expected: background_grant_refresh=passed, within about one hour plus worker delay.
# The 3600-second server advisory is honoured; there is no test-only short cadence.
python3 scripts/lab/task8e2b/live.py commit
python3 scripts/lab/task8e2b/live.py verify-upload
# Expected: committed_metric_delivered=passed for a NEW committed event.
printf 'Revoke ONLY this synthetic machine in My machines and confirm there. Press Enter after revocation: '
read -r TASK8E2B_CONTINUE
python3 scripts/lab/task8e2b/live.py commit
python3 scripts/lab/task8e2b/live.py verify-revoked
# Expected: upload_401_and_bootstrap_retained=passed. This checks a new retained
# committed row, no delivery increase, new HTTP 401 in the private daemon log,
# and the exact bootstrap digest recorded before revocation.
python3 scripts/lab/task8e2b/live.py stop
# Expected: isolated_daemon_stopped=passed. The revoked credential remains stored.
```

Return only the `IT-T8e2b-01` summary lines and safe failure codes to the lead.
Never send the private daemon log, the installation ID file or Keychain values.
A local `delivered_ts` is Endpoint acknowledgement evidence; the lead should also
record the synthetic commit's matching server receipt before marking this gate
complete. Grant refresh on 401 retaining the file is additionally pinned in unit
tests; there is no forced-refresh command or clock shortcut in this helper.

The helper keeps its repeatable lab under the test account's
`~/AIProjects/Task8e2b-live`, with separate config, internal databases and sockets.
On any failure after starting, use the same `stop` command before investigating.
Do not use a generic installed `git-ai bg shutdown` without this isolation.
Reusing a previous lab's data does not count as a fresh empty-enrollment test;
archive that lab with the lead and start clean before rerunning the whole gate.
