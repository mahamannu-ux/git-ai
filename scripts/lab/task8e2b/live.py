#!/usr/bin/env python3
"""Founder-run IT-T8e2b-01. Never installs or operates the existing Endpoint.

The Pilot lead supplies the local synthetic stack, developer approval and admin
repository grant/revocation. This helper operates only a dedicated lab on the
trackaimdmtest account. No credential or device code is read by Python.
"""
import argparse
import pwd
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
from urllib.parse import urlsplit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["enroll", "start", "wait-grant", "commit", "verify-upload", "verify-revoked", "stop"])
    parser.add_argument("--server")
    args = parser.parse_args()
    if sys.platform != "darwin" or pwd.getpwuid(os.getuid()).pw_name != "trackaimdmtest":
        raise RuntimeError("run_only_in_macos_trackaimdmtest")
    root = Path(__file__).resolve().parents[3]
    binary = root / "target/debug/git-ai"
    if not binary.is_file():
        raise RuntimeError("build_debug_binary_first")
    lab = Path(pwd.getpwuid(os.getuid()).pw_dir) / "AIProjects/Task8e2b-live"
    internal = lab / ".git-ai/internal"
    internal.mkdir(parents=True, exist_ok=True)
    lab.chmod(0o700)
    config = lab / ".git-ai/config.json"
    policy = lab / ".git-ai/trackai-delivery-policy.json"
    marker = policy.with_name(policy.name + ".enrollment.json")
    # Match DaemonConfig's deterministic short-socket fallback without ever
    # probing the account's installed daemon.
    sockets = internal / "daemon"
    if len(str(sockets / "control.sock")) >= 100 or len(str(sockets / "trace2.sock")) >= 100:
        import tempfile
        sockets = Path(tempfile.gettempdir()) / ("git-ai-d-" + hashlib.sha256(str(internal).encode()).hexdigest()[:16])
        trace = sockets / "trace.sock"
    else:
        trace = sockets / "trace2.sock"
    control = sockets / "control.sock"
    env = {key: value for key, value in os.environ.items()
        if not key.startswith(("GIT_AI", "GITAI_", "GIT_TRACE", "GIT_CONFIG_"))}
    # These overrides describe the subprocess's isolated home, like TestRepo;
    # the caller's HOME and normal Endpoint environment are unchanged.
    env.update({"HOME": str(lab), "GIT_AI_TEST_HOME": str(lab),
        "GIT_AI_DAEMON_HOME": str(lab),
        "GIT_AI_DAEMON_TRACE_SOCKET": str(trace), "GIT_AI_DAEMON_CONTROL_SOCKET": str(control),
        "GIT_AI_TRACKAI_DELIVERY_POLICY_PATH": str(policy),
        "GIT_AI_TEST_DB_PATH": str(internal / "db"),
        "GIT_AI_TEST_METRICS_DB_PATH": str(internal / "metrics-db"),
        "GIT_AI_TEST_NOTES_DB_PATH": str(internal / "notes-db"),
        "GIT_CONFIG_GLOBAL": str(lab / "gitconfig"), "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AI_DEBUG": "0"})
    for name in ["GIT_AI", "GIT_AI_TRACKAI_CREDENTIAL_KEYRING_PATH", "GIT_AI_TEST_CONFIG_PATCH", "GIT_TRACE2_EVENT", "GIT_TRACE2", "GIT_TRACE2_PERF"]:
        env.pop(name, None)

    def call(argv, cwd=lab, visible=False):
        result = subprocess.run(argv, cwd=cwd, env=env, text=True,
            stdout=None if visible else subprocess.PIPE, stderr=None if visible else subprocess.PIPE)
        if result.returncode:
            raise RuntimeError("lab_command_failed")
        return result

    def repositories():
        value = json.loads(policy.read_text())
        return value["repositories"]

    def metrics():
        database = internal / "metrics-db"
        connection = sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)
        try:
            return connection.execute("SELECT count(*), coalesce(sum(delivered_ts IS NOT NULL),0), coalesce(sum(quarantined_at IS NOT NULL),0), coalesce(sum(attempts),0) FROM metrics WHERE delivery_repository_url IS NOT NULL AND json_extract(event_json,'$.e')=1").fetchone()
        finally:
            connection.close()

    if args.action == "enroll":
        url = urlsplit(args.server or "")
        if url.scheme != "http" or url.hostname not in ["localhost", "127.0.0.1", "::1"] or not url.port or url.username or url.password or url.query or url.fragment or url.path not in ["", "/"]:
            raise RuntimeError("local_loopback_debug_server_required")
        if config.exists():
            if json.loads(config.read_text())["api_base_url"] != args.server.rstrip("/"):
                raise RuntimeError("reuse_the_same_lab_server_or_create_a_new_lab")
        else:
            config.write_text(json.dumps({"git_path": "/usr/bin/git", "api_base_url":args.server.rstrip("/"),
                "feature_flags":{"daemon_log_upload":False,"transcript_streaming":False,"transcript_sweep":False}}))
            config.chmod(0o600)
        call([str(binary),"enroll","--server",args.server,"--name","Task8e2b synthetic Mac"],visible=True)
        if repositories():
            raise RuntimeError("initial_zero_repositories_expected")
        print("IT-T8e2b-01 enrolled_empty=passed")
    elif args.action == "start":
        if not marker.is_file() or control.exists():
            raise RuntimeError("enroll_first_and_do_not_start_a_second_lab_daemon")
        log = lab / "daemon.log"
        with log.open("ab") as output:
            log.chmod(0o600)
            process = subprocess.Popen([str(binary),"bg","run"],cwd=lab,env=env,stdout=output,stderr=output,start_new_session=True)
        for _ in range(60):
            if process.poll() is not None:
                raise RuntimeError("lab_daemon_exited")
            if control.exists() and (internal / "metrics-db").exists():
                result = subprocess.run(["/usr/sbin/lsof","-a","-p",str(process.pid),"-Fn"],text=True,capture_output=True)
                if "n" + str(internal / "metrics-db") in result.stdout.splitlines():
                    print("IT-T8e2b-01 isolated_daemon_database=passed")
                    return
            time.sleep(1)
        raise RuntimeError("isolated_daemon_database_not_proven")
    elif args.action == "wait-grant":
        for tick in range(740):
            if len(repositories()) == 1:
                print("IT-T8e2b-01 background_grant_refresh=passed")
                return
            if tick % 12 == 0:
                print("IT-T8e2b-01 waiting_for_hourly_refresh", flush=True)
            time.sleep(5)
        raise RuntimeError("grant_refresh_timed_out")
    elif args.action == "commit":
        if not control.exists() or len(repositories()) != 1:
            raise RuntimeError("isolated_daemon_and_one_grant_required")
        repo = lab / "synthetic-repository"
        repo.mkdir(exist_ok=True)
        env["GIT_TRACE2_EVENT"] = "af_unix:stream:" + str(trace)
        env["GIT_TRACE2_EVENT_NESTING"] = "0"
        git = ["/usr/bin/git", "-c", "user.name=Task8e2b", "-c", "user.email=synthetic@example.invalid", "-c", "core.hooksPath=" + str(lab / "empty-hooks")]
        if not (repo / ".git").exists():
            call(git + ["init","-b","main"],repo)
            call(git + ["remote","add","origin",repositories()[0]["repository_url"]],repo)
        (lab / "commit-baseline.json").write_text(json.dumps({"delivered":metrics()[1]}))
        test_file = repo / "lab.txt"
        with test_file.open("a") as output:
            output.write("Task8e2b synthetic line\n")
        call([str(binary),"checkpoint","mock_ai","lab.txt"],repo)
        call(git + ["add","lab.txt"],repo)
        call(git + ["commit","-m","Task8e2b synthetic commit"],repo)
        # Await has its own timeout; retained row assertions below determine pass.
        subprocess.run([str(binary),"await","--timeout","30"],cwd=repo,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        print("IT-T8e2b-01 synthetic_commit_created=passed")
    elif args.action == "verify-upload":
        before = json.loads((lab / "commit-baseline.json").read_text())
        for _ in range(30):
            total, delivered, quarantined, attempts = metrics()
            if delivered > before["delivered"]:
                (lab / "revocation-baseline.json").write_text(json.dumps({"policy_sha256":hashlib.sha256(policy.read_bytes()).hexdigest(),"total":total,"delivered":delivered,"attempts":attempts,"log_bytes":(lab / "daemon.log").stat().st_size}))
                print("IT-T8e2b-01 committed_metric_delivered=passed")
                return
            time.sleep(2)
        raise RuntimeError("no_delivered_committed_metric")
    elif args.action == "verify-revoked":
        baseline = json.loads((lab / "revocation-baseline.json").read_text())
        for _ in range(30):
            total, delivered, quarantined, attempts = metrics()
            if total > baseline["total"] and attempts > baseline["attempts"] and delivered == baseline["delivered"]:
                if hashlib.sha256(policy.read_bytes()).hexdigest() != baseline["policy_sha256"]:
                    raise RuntimeError("bootstrap_changed_after_revocation")
                with (lab / "daemon.log").open("rb") as log:
                    log.seek(baseline["log_bytes"])
                    if b"Metrics upload HTTP 401:" not in log.read():
                        time.sleep(2)
                        continue
                print("IT-T8e2b-01 upload_401_and_bootstrap_retained=passed")
                return
            time.sleep(2)
        raise RuntimeError("revoked_upload_attempt_not_observed")
    elif args.action == "stop":
        call([str(binary),"bg","shutdown"])
        print("IT-T8e2b-01 isolated_daemon_stopped=passed")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        print("IT-T8e2b-01 result=failed reason=" + str(error), file=sys.stderr)
        sys.exit(1)
    except Exception:
        # Never dump exception values or local configuration into the transcript.
        print("IT-T8e2b-01 result=failed (inspect this action with the lead)",file=sys.stderr)
        sys.exit(1)
