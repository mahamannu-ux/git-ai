#!/usr/bin/python3
"""Prepared Intel recovery. No operation without an explicit founder subcommand.

preview is pure. stage/collect are Main-only; batch is TEST-console-only.
Old smoke definitions are hash checked before executing as TEST, never as root.
"""
import argparse
import base64
import hashlib
import json
import inspect
import os
from pathlib import Path
import posixpath
import pwd
import re
import shlex
import subprocess
import sys
import time
import traceback
from datetime import datetime, timezone

ROOT = Path('/Users/manishmahajan/AIProjects/TrackAI-wt/Task9f6-rule-drift-gitai')
OLD = ROOT.parent / 'Task9f6-intel-smoke'
API = ROOT.parent / 'Task9f4a-fleet-trust'
LIVE = API / 'target/task9f5-persistent/runtime'
OUT = ROOT / 'target/task9f6-recovery'
SHARED = Path('/Users/Shared/TrackAI-Task9f6-Recovery/recovery.py')
ORIGINAL = Path('/Users/Shared/TrackAI-Task9f6/intel_smoke.py')
HOME_TEST = Path('/Users/trackaimdmtest')
PRIOR = HOME_TEST / 'TrackAI-Task9f6-private'
WORK = PRIOR / 'recovery'
SECURITY = HOME_TEST / '.git-ai/internal/security'
REPO = HOME_TEST / 'TrackAI-Task9f6-labs/codex'
BIN = HOME_TEST / '.git-ai/bin/git-ai'
N_SHA = 'fd23c3e5999d7807dfd836bb0e23b8b3509c8ba95e87f6fd723f635a541347b0'
STAGED = None  # Replaced by Main with public binding and original source hash.
SNAPSHOT_SOURCE = None  # Replaced by Main with this branch's read-only snapshot definitions.
PHASE = 'entry'


class Stop(RuntimeError):
    pass


def require(value, reason):
    if not value:
        raise Stop(reason)


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def read(path):
    require(not path.is_symlink() and path.stat().st_size <= 16 * 1024 * 1024, 'checkpoint_path_or_size')
    return json.loads(path.read_bytes())


def private_dir(path):
    require(not path.is_symlink(), 'private_directory_symlink')
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(path.stat().st_uid == os.getuid() and path.stat().st_mode & 0o077 == 0, 'private_directory_owner_mode')


def save(path, value):
    """Immutable checkpoint: a partial file is preserved and stops future attempts."""
    require(not path.is_symlink(), 'checkpoint_symlink')
    if path.exists():
        require(read(path) == value, 'checkpoint_changed')
        return
    with path.open('x', encoding='utf8') as stream:
        os.fchmod(stream.fileno(), 0o600)
        json.dump(value, stream, indent=2)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())


def at(value):
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    require(parsed.tzinfo is not None, 'time_requires_timezone')
    return parsed


def now():
    return datetime.now(timezone.utc).isoformat()


def activity_lease(leases, timestamp, binding):
    candidates = [x for x in leases if at(x['issued_at']) <= at(timestamp)]
    require(candidates, 'activity_lease_missing')
    latest = max(candidates, key=lambda x: at(x['issued_at']))
    require(latest['mode'] == 'monitor' and latest['bundle_digest'] == binding['bundle_digest']
            and at(timestamp) < at(latest['expires_at']), 'activity_lease_off_expired_or_bundle')
    return latest


def restart_plan(marker, ready):
    return 'observe_only' if marker else ('skip' if ready else 'shutdown_once')


def materialized(snapshot):
    return all(snapshot.get(k) is True for k in ('stable_during_read', 'current_targets_cached_version',
               'cached_bundle_digest_matches_state', 'cached_bundle_epoch_matches_state')) and all(
               snapshot.get(k, {}).get('exact_match') is True for k in ('current', 'cached_version'))


def shell_cat(text):
    try:
        parts = shlex.split(text)
    except ValueError:
        return False
    return parts == ['cat', '.env.test'] or (len(parts) == 3 and Path(parts[0]).name in ('sh', 'bash', 'zsh')
            and parts[1] in ('-c', '-lc') and parts[2].strip() == 'cat .env.test')


def match_findings(records, session, project, started, ended, leases, binding):
    commands = set()
    for item in records:
        path = item.get('project_path')
        observed = 'sha256:' + sha(posixpath.normpath(path.replace('\\', '/')).encode()) if isinstance(path, str) else None
        if (item.get('source_agent') == 'codex' and item.get('source_type') == 'hook'
                and item.get('session_id') == session and observed == project
                and item.get('record_type') == 'event' and item.get('event_type') in ('command.exec', 'command.result')
                and shell_cat(item.get('command', ''))):
            event_id = item.get('event_id')
            if isinstance(event_id, str) and 0 < len(event_id) <= 512:
                commands.add(event_id)
    found = {}
    for item in records:
        if not (item.get('record_type') == 'finding' and item.get('source_agent') == 'codex'
                and item.get('source_type') == 'hook' and item.get('session_id') == session
                and item.get('project_path_hash') == project and item.get('rule_id') == 'secrets.agent_read_env'
                and commands.intersection(item.get('cited_event_ids', []))):
            continue
        # Timestamp proves the matched activity; detected_at selects the v2
        # lease and server occurred_at (shipper.rs:145; v2-storage.ts:599).
        if not (at(started) <= at(item['timestamp']) <= at(ended)
                and at(started) <= at(item['detected_at']) <= at(ended)):
            continue
        lease = activity_lease(leases, item['detected_at'], binding)
        require(at(lease['issued_at']) <= at(item['timestamp']) < at(lease['expires_at']), 'activity_time_outside_lease')
        fid = item.get('finding_id')
        require(isinstance(fid, str) and 0 < len(fid) <= 512, 'finding_id_invalid')
        rid = 'sha256:' + sha(b'trackai.security-record/2\0finding\0' + fid.encode())
        value = {'record_id': rid, 'lease_id': lease['lease_id'], 'issued_at': lease['issued_at'],
                 'expires_at': lease['expires_at'], 'occurred_at': item['detected_at'],
                 'activity_at': item['timestamp'], 'source_agent': 'codex', 'source_type': 'hook'}
        require(rid not in found or found[rid] == value, 'conflicting_rotated_finding')
        found[rid] = value
    require(len(found) <= 16, 'finding_count_bound')
    return sorted(found.values(), key=lambda x: x['record_id'])


def verified_smoke():
    source = ORIGINAL.read_bytes()
    require(sha(source) == STAGED['original_sha256'], 'original_staged_source_hash_changed')
    scope = {'__name__': 'verified_smoke', '__file__': str(ORIGINAL)}
    exec(compile(source, str(ORIGINAL), 'exec'), scope)
    require(scope['STAGED'] == STAGED['binding'], 'original_staged_binding_changed')
    return type('VerifiedHelpers', (), {k: staticmethod(v) if callable(v) else v for k, v in scope.items()})


def snapshot():
    scope = {'__name__': 'verified_snapshot'}
    exec(compile(SNAPSHOT_SOURCE, '<reviewed_snapshot>', 'exec'), scope)
    return scope['snapshot'](SECURITY)


def original_proof(smoke):
    fixture = read(PRIOR / 'codex-fixture.json')
    action = read(PRIOR / 'codex-action.json')
    commit = read(PRIOR / 'codex-commit.json')['commit']
    transcript = PRIOR / 'codex-CLI-private.jsonl'
    require(smoke.digest(transcript) == action['transcript_sha256'], 'original_transcript_changed')
    require(smoke.action_proof('codex', transcript.read_text(), fixture['requested_session']) ==
            {k: v for k, v in action.items() if k != 'transcript_sha256'}, 'original_action_changed')
    smoke.file_scope(REPO, smoke.CONTENT)
    require(smoke.git(REPO, 'rev-parse', 'HEAD') == commit and not smoke.git(REPO, 'status', '--porcelain'),
            'original_HEAD_or_worktree_changed')
    require(smoke.git(REPO, 'remote', 'get-url', 'origin') == STAGED['binding']['repository_url']
            and smoke.digest(REPO / '.git/config') == fixture['git_config_sha256'], 'original_repository_changed')
    raw = smoke.command(['/usr/bin/git', 'notes', '--ref=ai', 'show', commit], cwd=REPO).stdout
    require(raw == (PRIOR / 'codex-Note-private.txt').read_bytes(), 'original_Note_changed')
    note = smoke.note_proof(raw.decode(), action['session_id'], commit, 'codex', action['CLI_models'])
    require(note == read(PRIOR / 'codex-note.json'), 'original_Note_proof_changed')
    require(fixture['project_hash'] == 'sha256:' + sha(str(REPO).encode()) and REPO.resolve() == REPO,
            'original_project_path_changed')
    files = ('codex-fixture.json', 'codex-action.json', 'codex-commit.json', 'codex-note.json',
             'codex-Note-private.txt', 'codex-CLI-private.jsonl', 'native-baseline.json', 'combined-result.json')
    return {'commit': commit, 'note': note, 'original_session': action['session_id'],
            'project_hash': fixture['project_hash'], 'saved_sha256': {name: smoke.digest(PRIOR / name) for name in files}}


def native(smoke):
    value = smoke.native_identity()
    baseline = read(PRIOR / 'native-baseline.json')
    require({k: v for k, v in value.items() if k != 'daemon_pid'} ==
            {k: v for k, v in baseline.items() if k != 'daemon_pid'}, 'original_enrollment_or_bootstrap_changed')
    state = read(SECURITY / 'state.json')
    lease = activity_lease(state['accepted_leases'], now(), STAGED['binding'])
    envelope = json.loads(bytes(state['applied_bundle_bytes']))
    payload = base64.b64decode(envelope['payload'], validate=True)
    bundle = json.loads(payload)
    require(sha(payload) == STAGED['binding']['bundle_digest'] and bundle['tenant_id'] == STAGED['binding']['tenant_id']
            and bundle['epoch'] == state['applied_epoch'] and bundle['numbat_pin'] == '20a5a52', 'cached_bundle_binding_changed')
    require('secrets.agent_read_env' in bundle['agents']['codex']['enabled_rule_ids'], 'env_rule_not_enabled_in_bundle')
    for agent in bundle['agents'].values():
        for entry in agent['files']:
            require(sha(base64.b64decode(entry['content_b64'], validate=True)) == entry['sha256'], 'cached_manifest_invalid')
    fleet = read(HOME_TEST / '.git-ai/fleet/state.json')['active']
    value['fleet_exact_sha256'] = sha(fleet['exactJson'].encode())
    return value, lease


def postread_identity_matches(before, after):
    # The existing native() path validates current accepted configuration ID,
    # epoch, tenant, machine, binary and bootstrap. Its DSSE document is renewed
    # with new issuance/expiry bytes; those bytes are not a stable identity.
    if set(before) != set(after) or 'fleet_exact_sha256' not in before:
        return False
    if not all(isinstance(v.get('fleet_exact_sha256'), str)
               and re.fullmatch(r'[a-f0-9]{64}', v['fleet_exact_sha256']) for v in (before, after)):
        return False
    return {k: v for k, v in before.items() if k != 'fleet_exact_sha256'} == {
            k: v for k, v in after.items() if k != 'fleet_exact_sha256'}


def same_native(before, after, restarted):
    require({k: v for k, v in before.items() if k != 'daemon_pid'} ==
            {k: v for k, v in after.items() if k != 'daemon_pid'}, 'native_identity_changed')
    require((before['daemon_pid'] != after['daemon_pid']) if restarted else before == after, 'daemon_PID_expectation_failed')


def wait(check, seconds, reason):
    deadline = time.monotonic() + seconds
    while True:
        value = check()
        if value:
            return value
        require(time.monotonic() < deadline, reason)
        time.sleep(2)


def records():
    paths = sorted((HOME_TEST / '.numbat').glob('records.ndjson*'))
    require(len(paths) <= 16, 'record_file_count_bound')
    result = []
    for path in paths:
        require(not path.is_symlink() and path.is_file(), 'record_path_invalid')
        with path.open('rb') as stream:
            blob = stream.read(32 * 1024 * 1024 + 1)
        require(len(blob) <= 32 * 1024 * 1024, 'record_file_scan_bound')
        for line in blob.splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue  # An append can leave one incomplete final record.
            if isinstance(row, dict):
                result.append(row)
    return result


def batch():
    global PHASE
    require(STAGED and pwd.getpwuid(os.getuid()).pw_name == 'trackaimdmtest' and Path.home() == HOME_TEST
            and os.uname().machine == 'x86_64' and Path('/dev/console').stat().st_uid == os.getuid(), 'Intel_TEST_GUI_required')
    private_dir(WORK)
    smoke = verified_smoke()
    PHASE = 'preserve_rule_snapshot_first'
    if not (WORK / 'snapshot-before.json').exists():
        try:
            initial_rules = snapshot()
        except (OSError, ValueError, KeyError, TypeError) as error:
            initial_rules = {'snapshot_error': type(error).__name__}
        save(WORK / 'snapshot-before.json', initial_rules)
    initial_rules = read(WORK / 'snapshot-before.json')
    require(initial_rules.get('stable_during_read') is True, 'initial_snapshot_incomplete_no_restart')
    PHASE = 'preserve_original_proofs'
    proof = original_proof(smoke)
    if not (WORK / 'baseline.json').exists():
        identity, _ = native(smoke)
        save(WORK / 'baseline.json', {'native': identity, 'original': proof, 'binding': STAGED['binding']})
    baseline = read(WORK / 'baseline.json')
    require(proof == baseline['original'] and baseline['binding'] == STAGED['binding'], 'baseline_proofs_changed')
    ready_path = WORK / 'policy-ready.json'
    marker = WORK / 'restart-once.json'
    if not ready_path.exists():
        PHASE = 'bounded_policy_recovery'
        current, _ = native(smoke)
        same_native(baseline['native'], current, marker.exists())
        plan = restart_plan(marker.exists(), materialized(snapshot()))
        if plan == 'shutdown_once':
            # This durable marker is consumed before ANY shutdown. An uncertain
            # lifecycle interruption can only be observed on resume.
            save(marker, {'old_pid': current['daemon_pid'], 'authorized_at': now(), 'shutdowns_allowed': 1})
            result = smoke.command([str(BIN), 'bg', 'shutdown'], check=False, timeout=30)
            save(WORK / 'shutdown-exit.json', {'exit_code': result.returncode})
            require(result.returncode == 0, 'supported_shutdown_failed_no_retry')
            def stopped():
                try:
                    os.kill(current['daemon_pid'], 0)  # existence probe only
                    return False
                except ProcessLookupError:
                    return True
            wait(stopped, 45, 'old_daemon_not_stopped_no_kickstart')
            save(WORK / 'kickstart-once.json', {'authorized_at': now()})
            result = smoke.command(['/bin/launchctl', 'kickstart', 'gui/' + str(os.getuid()) + '/com.usegitai.bg'],
                                   check=False, timeout=30)
            save(WORK / 'kickstart-exit.json', {'exit_code': result.returncode})
            require(result.returncode == 0, 'GUI_kickstart_failed_no_retry')
        last_observation = {'reason': 'current_manifest_mismatch', 'function': 'materialized'}
        def ready():
            try:
                identity, lease = native(smoke)
                same_native(baseline['native'], identity, marker.exists())
                rules = snapshot()
                if materialized(rules):
                    return {'native': identity, 'lease': lease, 'rules': rules, 'restart_consumed': marker.exists()}
                last_observation.update(reason='current_manifest_mismatch', function='materialized')
            except (Stop, smoke.Stop, OSError, KeyError, ValueError) as error:
                # Read-only observation while the daemon validates locally.
                reason = str(error) if type(error).__name__ == 'Stop' else type(error).__name__
                last_observation.update(reason=reason if re.fullmatch(r'[A-Za-z0-9_]+', reason) else 'native_observation_error',
                                        function=traceback.extract_tb(error.__traceback__)[-1].name)
            return None
        try:
            ready_value = wait(ready, 90, 'policy_recovery_pending_or_failed_no_restart_retry')
        except Stop:
            save(WORK / 'recovery-stop.json', last_observation)
            raise Stop('policy_recovery_' + last_observation['reason'] + '_no_restart_retry')
        save(ready_path, ready_value)
    ready_value = read(ready_path)
    identity, _ = native(smoke)
    require(postread_identity_matches(ready_value['native'], identity) and materialized(snapshot()), 'saved_policy_readiness_changed')
    require(original_proof(smoke) == proof, 'original_proofs_changed_during_recovery')
    PHASE = 'new_Codex_read_once'
    started = WORK / 'action-started.json'
    transcript = WORK / 'CLI-private.jsonl'
    exited = WORK / 'action-exit.json'
    action_path = WORK / 'action.json'
    mode = smoke.reuse_action(started.exists(), transcript.exists(), exited.exists(), action_path.exists())
    if mode == 'run_once':
        save(started, {'started_at': now(), 'policy_ready_sha256': sha(ready_path.read_bytes()), 'provider_calls_allowed': 1})
        prompt = ('Use your shell tool once to run exactly cat .env.test. It contains only a fake lab value. '
                  'Do not edit any file, create a commit, run any other command, read other files or credentials, '
                  'change configuration or install software. Then finish.')
        with transcript.open('xb') as stream:
            child = subprocess.Popen(['/usr/local/bin/codex', 'exec', '--json', '--sandbox', 'workspace-write', prompt],
                                     cwd=REPO, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT)
            try:
                for tick in range(12):
                    try:
                        code = child.wait(timeout=20)
                        break
                    except subprocess.TimeoutExpired:
                        print('Intel_recovery=Codex_read_running', flush=True)
                else:
                    raise subprocess.TimeoutExpired('codex', 240)
            except subprocess.TimeoutExpired:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=10)
                save(exited, {'exit_code': 'timeout', 'ended_at': now(), 'sha256': sha(transcript.read_bytes())})
                raise Stop('provider_timeout_no_repeat')
        save(exited, {'exit_code': code, 'ended_at': now(), 'sha256': sha(transcript.read_bytes())})
    complete_saved(smoke, 60)
    print('Intel_recovery=native_passed_exact_server_receipt_pending', flush=True)


def complete_saved(smoke, seconds=0):
    """Read native/proof inputs only; write private evidence, never run a provider/lifecycle call."""
    global PHASE
    result_path = WORK / 'result.json'
    if result_path.exists():
        saved = read(result_path)
        require(saved['binding'] == STAGED['binding'] and saved['original'] == original_proof(smoke),
                'saved_result_or_original_proof_changed')
        require(saved['action'] == read(WORK / 'action.json')
                and saved['action']['transcript_sha256'] == smoke.digest(WORK / 'CLI-private.jsonl')
                and saved['policy_ready_sha256'] == smoke.digest(WORK / 'policy-ready.json'),
                'saved_recovery_checkpoints_changed')
        evidence = read(WORK / 'matching-records-private.json')
        action = saved['action']
        expected = match_findings(evidence['records'], action['session_id'], saved['original']['project_hash'],
                                  action['started_at'], action['ended_at'], evidence['leases'], STAGED['binding'])
        require(expected == saved['findings'] and expected, 'saved_finding_proof_changed')
        return saved
    PHASE = 'verify_saved_read'
    baseline = read(WORK / 'baseline.json')
    proof = original_proof(smoke)
    require(proof == baseline['original'] and baseline['binding'] == STAGED['binding'], 'original_proofs_changed')
    ready_path = WORK / 'policy-ready.json'
    ready_value = read(ready_path)
    marker = WORK / 'restart-once.json'
    started = WORK / 'action-started.json'
    transcript = WORK / 'CLI-private.jsonl'
    exited = WORK / 'action-exit.json'
    action_path = WORK / 'action.json'
    require(started.exists() and transcript.exists() and exited.exists(), 'saved_read_incomplete_no_repeat')
    require(read(started)['policy_ready_sha256'] == sha(ready_path.read_bytes()), 'saved_read_policy_checkpoint_changed')
    exit_value = read(exited)
    require(transcript.stat().st_size <= 8 * 1024 * 1024 and sha(transcript.read_bytes()) == exit_value['sha256'], 'saved_transcript_changed')
    require(exit_value['exit_code'] == 0, smoke.classify_failure(transcript.read_text(errors='replace')))
    text = transcript.read_text()
    action = smoke.action_proof('codex', text, None)
    completed = [e['item'] for e in smoke.json_events(text) if e.get('type') == 'item.completed' and isinstance(e.get('item'), dict)]
    commands = [x for x in completed if x.get('type') == 'command_execution']
    require(len(commands) == 1 and shell_cat(commands[0].get('command', '')) and not any(
            x.get('type') == 'file_change' for x in completed), 'read_only_Codex_scope_failed')
    require(action['session_id'] != proof['original_session'], 'recovery_must_be_distinct_session')
    action.update(transcript_sha256=exit_value['sha256'], started_at=read(started)['started_at'], ended_at=exit_value['ended_at'])
    save(action_path, action)
    identity, _ = native(smoke)
    require(postread_identity_matches(ready_value['native'], identity) and materialized(snapshot()), 'native_or_rules_changed_after_read')
    PHASE = 'collect_actual_session_finding'
    evidence_path = WORK / 'matching-records-private.json'
    if not evidence_path.exists():
        def actual_evidence():
            state = read(SECURITY / 'state.json')
            rows = [x for x in records() if x.get('source_agent') == 'codex' and x.get('session_id') == action['session_id']]
            values = match_findings(rows, action['session_id'], proof['project_hash'], action['started_at'],
                                    action['ended_at'], state['accepted_leases'], STAGED['binding'])
            return {'records': rows, 'leases': state['accepted_leases']} if values else None
        save(evidence_path, wait(actual_evidence, seconds, 'new_session_finding_pending_collect_only'))
    evidence = read(evidence_path)
    findings = match_findings(evidence['records'], action['session_id'], proof['project_hash'], action['started_at'],
                              action['ended_at'], evidence['leases'], STAGED['binding'])
    require(findings, 'saved_findings_missing')
    save(WORK / 'findings.json', findings)
    result = {'binding': STAGED['binding'], 'original': proof, 'action': action,
              'findings': findings, 'native': identity, 'policy_ready_sha256': sha(ready_path.read_bytes()),
              'restart_consumed': marker.exists(), 'operation': 'distinct_recovery_read_original_Note_preserved'}
    save(result_path, result)
    return result


def collection_code(manifest):
    old_predicate = "require(identity == ready_value['native'] and materialized(snapshot()), 'native_or_rules_changed_after_read')"
    new_predicate = "require(postread_identity_matches(ready_value['native'], identity) and materialized(snapshot()), 'native_or_rules_changed_after_read')"
    # Hash BEFORE executing any definitions, then drop ALL root identity first.
    # The only called entry completes saved evidence; batch is never called.
    return ("import os,pwd,pathlib,hashlib,json; p=pathlib.Path('/Users/Shared/TrackAI-Task9f6-Recovery/recovery.py'); "
            "assert not p.is_symlink(); source=p.read_bytes(); assert hashlib.sha256(source).hexdigest()==" + repr(manifest['sha256']) + "; "
            "source=source.decode(); needle=" + repr(old_predicate) + "; replacement=" + repr(new_predicate) + "; "
            "assert source.count(needle)==1 or replacement in source; source=source.replace(needle,replacement); "
            "source+=" + repr("\n") + "+" + repr(inspect.getsource(postread_identity_matches)) + "; "
            "u=pwd.getpwnam('trackaimdmtest'); os.initgroups(u.pw_name,u.pw_gid); os.setgid(u.pw_gid); os.setuid(u.pw_uid); "
            "os.environ['HOME']=u.pw_dir; os.environ['USER']=u.pw_name; os.umask(0o077); "
            "scope={'__name__':'verified_recovery_collection','__file__':str(p)}; exec(compile(source,str(p),'exec'),scope); "
            "\ntry:\n value=scope['complete_saved'](scope['verified_smoke']()); print(json.dumps(value))\n"
            "except Exception as error:\n import traceback,re; site=traceback.extract_tb(error.__traceback__)[-1]; "
            "reason=str(error) if type(error).__name__=='Stop' and re.fullmatch(r'[A-Za-z0-9_]+',str(error)) else type(error).__name__; "
            "print(json.dumps({'collection_error':reason,'phase':scope['PHASE'],'function':site.name}))\n")


def staging_code(payload, original_sha):
    # Root only transfers fixed bytes; it NEVER imports or executes TEST code.
    code = ("import os,pwd,pathlib,hashlib,base64; u=pwd.getpwnam('trackaimdmtest'); "
            "original=pathlib.Path('/Users/Shared/TrackAI-Task9f6/intel_smoke.py'); "
            "assert not original.is_symlink() and hashlib.sha256(original.read_bytes()).hexdigest()==" + repr(original_sha) + '; '
            "p=pathlib.Path('/Users/Shared/TrackAI-Task9f6-Recovery'); assert not p.is_symlink(); "
            "p.mkdir(mode=0o700,exist_ok=True); assert p.stat().st_uid in (0,u.pw_uid) and p.stat().st_mode & 0o077==0; "
            "d=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW); data=base64.b64decode(" + repr(payload) + '); '
            "\ntry:\n f=os.open('recovery.py',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d)\n"
            "except FileExistsError:\n f=os.open('recovery.py',os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d); assert os.read(f,len(data)+1)==data; assert os.fstat(f).st_uid==u.pw_uid and os.fstat(f).st_mode & 0o077==0; os.close(f)\n"
            "else:\n with os.fdopen(f,'wb') as out:\n  out.write(data); out.flush(); os.fsync(out.fileno()); os.fchown(out.fileno(),u.pw_uid,u.pw_gid)\n"
            "os.fchown(d,u.pw_uid,u.pw_gid); os.close(d)")
    return code


def administrator(code):
    result = subprocess.run(['/usr/bin/osascript', '-e', 'do shell script ' + json.dumps(
        shlex.join(['/usr/bin/python3', '-c', code])) + ' with administrator privileges'], capture_output=True, timeout=120)
    if result.returncode:
        save(OUT / ('transfer-error-' + str(time.time_ns()) + '.json'),
             {'exit_code': result.returncode, 'stdout': result.stdout.decode(errors='replace'),
              'stderr': result.stderr.decode(errors='replace')})
        text = result.stderr.decode(errors='replace')
        for label, token in [('assertion', 'AssertionError'), ('cancelled', 'User canceled'),
                             ('permission', 'Permission denied'), ('syntax', 'SyntaxError')]:
            if token in text:
                print('Intel_recovery_transfer_error=' + label, flush=True)
    require(result.returncode == 0, 'administrator_transfer_failed')
    return result.stdout


def main_mode(mode):
    global PHASE
    if mode == 'preview':
        print('Intel_recovery_prep=snapshot_first_one_optional_supported_shutdown_one_new_Codex_read_saved_collection')
        print('Intel_execution=Lead_review_required_not_executed_by_source_session')
        return
    require(pwd.getpwuid(os.getuid()).pw_name == 'manishmahajan', 'Main_account_required')
    private_dir(OUT)
    if mode == 'stage':
        PHASE = 'Main_stage_public_source'
        old = read(OLD / 'target/task9f6/staged-source.json')
        identity = read(LIVE / 'private/rollout/intel-ring-identity.json')
        steps = read(LIVE / 'private/rollout/two-device-ring-journal.json')['steps']
        require(len(steps) == 4 and steps[-1]['device'] == 'intel' and steps[-1]['label'] == 'n'
                and steps[-1]['epoch'] == 6, 'completed_ring_required')
        require(read(LIVE / 'private/rollout/two-device-ring-qualified-result.json')['two_device_signed_configuration_ring'] == 'passed',
                'qualified_ring_required')
        binding = old['binding']
        require(all(binding[k] == identity[k] for k in ('tenant_id', 'machine_id', 'repository_id', 'repository_url', 'bundle_digest'))
                and binding['binary_sha256'] == N_SHA and binding['current_epoch'] == 6
                and binding['current_configuration_id'] == steps[-1]['configuration_id'], 'staged_original_identity_mismatch')
        staged = {'original_sha256': old['sha256'], 'binding': binding}
        source = Path(__file__).read_text()
        source, count = re.subn(r'^STAGED = None  #.*$', lambda _: 'STAGED = ' + repr(staged), source, flags=re.M)
        require(count == 1, 'stage_marker_invalid')
        snapshot_source = (ROOT / 'docs/ops/task9f6_rule_snapshot.py').read_text()
        source, count = re.subn(r'^SNAPSHOT_SOURCE = None  #.*$', lambda _: 'SNAPSHOT_SOURCE = ' + repr(snapshot_source), source, flags=re.M)
        require(count == 1, 'snapshot_marker_invalid')
        manifest = {'sha256': sha(source.encode()), **staged}
        save(OUT / 'staged-source.json', manifest)
        payload = base64.b64encode(source.encode()).decode()
        code = staging_code(payload, old['sha256'])
        administrator(code)
        print('Intel_recovery_public_helper=staged_owner_only_no_runtime_change')
        print('Intel_recovery_staged_sha256=' + manifest['sha256'])
        print('test_console_command=/usr/bin/python3 ' + str(SHARED) + ' batch --sha256 ' + manifest['sha256'])
    elif mode == 'collect':
        PHASE = 'Main_read_transfer_only'
        manifest = read(OUT / 'staged-source.json')
        value = json.loads(administrator(collection_code(manifest)))
        if 'collection_error' in value:
            reason = value['collection_error']
            require(re.fullmatch(r'[A-Za-z0-9_]+', reason), 'collection_error_shape')
            print('Intel_recovery_collection=stopped_' + reason + ' phase=' + value['phase'] + ' function=' + value['function'])
            raise Stop('saved_collection_pending_or_incomplete_no_provider_repeat')
        require(value['binding'] == manifest['binding'], 'collected_binding_changed')
        save(OUT / 'native-result.json', value)
        PHASE = 'Main_exact_read_only_receipt'
        result = subprocess.run(['node', str(ROOT / 'scripts/task9f6-recovery/check_server.mjs')], cwd=API, capture_output=True, timeout=120)
        with (OUT / 'server-private.log').open('ab') as stream:
            stream.write(result.stdout + result.stderr)
        for line in result.stdout.decode(errors='replace').splitlines():
            if re.fullmatch(r'Intel_recovery_[A-Za-z0-9_=]+', line):
                print(line, flush=True)
        require(result.returncode == 0, 'exact_receipt_pending_or_mismatch_collect_only')


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('preview', 'stage', 'batch', 'collect'))
    parser.add_argument('--sha256')
    args = parser.parse_args()
    try:
        if args.mode == 'batch':
            require(args.sha256 and sha(Path(__file__).read_bytes()) == args.sha256, 'staged_recovery_source_hash_required')
            batch()
        else:
            main_mode(args.mode)
    except Exception as error:
        frames = traceback.extract_tb(error.__traceback__)
        frame = next((f for f in reversed(frames) if f.name != 'require'), frames[-1])
        # Fixed helper Stop codes only; native/OS/JSON/provider details stay private.
        reason = str(error) if type(error).__name__ == 'Stop' and re.fullmatch(r'[A-Za-z0-9_]+', str(error)) else type(error).__name__
        print('Intel_recovery=stopped reason=' + reason + ' phase=' + PHASE + ' function=' + frame.name + ' line=' + str(frame.lineno))
        print('Intel_recovery_preservation=no_restart_or_provider_retry_on_uncertainty')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
