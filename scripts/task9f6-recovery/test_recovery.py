"""Synthetic scope/resume/record tests only; never native acceptance."""
import copy
import ast
import hashlib
from pathlib import Path
import tempfile
import unittest
import recovery as r

BINDING = {'tenant_id': 'tenant', 'machine_id': 'machine', 'bundle_digest': 'bundle'}
LEASE = {'lease_id': 'lease', 'bundle_digest': 'bundle', 'mode': 'monitor',
         'issued_at': '2026-12-12T00:00:00Z', 'expires_at': '2026-12-13T00:00:00Z'}
SESSION = '11111111-2222-3333-4444-555555555555'
EVENT = {'record_type': 'event', 'source_agent': 'codex', 'source_type': 'hook',
         'session_id': SESSION, 'event_type': 'command.exec', 'event_id': 'event',
         'project_path': '/synthetic/repo', 'command': 'cat .env.test'}
FINDING = {'record_type': 'finding', 'source_agent': 'codex', 'source_type': 'hook',
           'session_id': SESSION, 'project_path_hash': 'sha256:' + hashlib.sha256(b'/synthetic/repo').hexdigest(),
           'rule_id': 'secrets.agent_read_env', 'finding_id': 'finding', 'cited_event_ids': ['event'],
           'timestamp': '2026-12-12T01:00:01Z', 'detected_at': '2026-12-12T01:00:02Z'}


class RecoveryTests(unittest.TestCase):
    def test_only_envelope_renewal_bytes_may_change_after_read(self):
        before = {'daemon_pid': 123, 'policy_sha256': 'policy', 'epoch': 6,
                  'configuration_id': 'config', 'fleet_exact_sha256': 'a' * 64}
        after = dict(before, fleet_exact_sha256='b' * 64)
        self.assertTrue(r.postread_identity_matches(before, after))
        for key in ('daemon_pid', 'policy_sha256', 'epoch', 'configuration_id'):
            with self.subTest(key=key):
                self.assertFalse(r.postread_identity_matches(before, dict(after, **{key: 'different'})))
        self.assertFalse(r.postread_identity_matches(before, dict(after, fleet_exact_sha256='invalid')))
        self.assertFalse(r.postread_identity_matches(before, {k:v for k,v in after.items() if k!='epoch'}))

    def test_collection_extension_has_real_newline_and_compiles(self):
        tree = ast.parse(r.collection_code({'sha256': 'a' * 64}))
        node = next(n for n in ast.walk(tree) if isinstance(n, ast.AugAssign)
                    and isinstance(n.target, ast.Name) and n.target.id == 'source')
        suffix = eval(compile(ast.Expression(node.value), '<pure-string>', 'eval'), {'__builtins__': {}})
        self.assertTrue(suffix.startswith('\n'))
        compile('x=1' + suffix, '<collection-extension-not-executed>', 'exec')

    def test_compatibility_patch_targets_one_postread_check_in_actual_prepared_source(self):
        import subprocess
        source = subprocess.check_output(['git', 'show',
            'fdfb8eb25ad6d53d74189b7cd913968c1ce56bcb:scripts/task9f6-recovery/recovery.py'], cwd=r.ROOT).decode()
        program = ast.parse(r.collection_code({'sha256': 'a' * 64}))
        values = {}
        for n in program.body:
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                if n.targets[0].id in ('needle', 'replacement'):
                    values[n.targets[0].id] = ast.literal_eval(n.value)
        self.assertEqual(source.count(values['needle']), 1)
        patched = source.replace(values['needle'], values['replacement'])
        self.assertIn("identity == ready_value['native'] and materialized(snapshot())", patched)
        self.assertIn(values['replacement'], patched)
        import inspect
        compile(patched + '\n' + inspect.getsource(r.postread_identity_matches), '<patched-prepared-source>', 'exec')

    def test_generated_transfer_programs_compile_without_running(self):
        stage = r.staging_code('c3ludGhldGlj', 'a' * 64)
        collect = r.collection_code({'sha256': 'a' * 64})
        compile(stage, '<synthetic-staging-not-run>', 'exec')
        compile(collect, '<synthetic-collection-not-run>', 'exec')
        self.assertNotIn('exec(', stage)
        self.assertLess(collect.index('os.setuid'), collect.index('exec('))
        self.assertLess(collect.index('hashlib.sha256'), collect.index('exec('))
        self.assertNotIn("['batch']", collect)

    def test_unverified_original_source_is_never_executed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'public.py'
            sentinel = Path(directory) / 'must-not-exist'
            path.write_text('from pathlib import Path\nPath(' + repr(str(sentinel)) + ').touch()\n')
            original, staged = r.ORIGINAL, r.STAGED
            try:
                r.ORIGINAL, r.STAGED = path, {'original_sha256': 'a' * 64}
                with self.assertRaisesRegex(r.Stop, 'original_staged_source_hash_changed'):
                    r.verified_smoke()
                self.assertFalse(sentinel.exists())
            finally:
                r.ORIGINAL, r.STAGED = original, staged

    def test_verified_reference_definitions_preserve_helper_calls(self):
        original, staged = r.ORIGINAL, r.STAGED
        try:
            r.ORIGINAL = r.OLD / 'scripts/task9f6/intel_smoke.py'
            r.STAGED = {'original_sha256': r.sha(r.ORIGINAL.read_bytes()), 'binding': None}
            helpers = r.verified_smoke()
            self.assertTrue(helpers.shell_cat("/bin/zsh -lc 'cat .env.test'"))
            self.assertEqual(helpers.reuse_action(True, True, True, True), 'verify_saved')
        finally:
            r.ORIGINAL, r.STAGED = original, staged

    def test_absent_initial_file_and_rotated_record_parsing(self):
        original_home = r.HOME_TEST
        try:
            with tempfile.TemporaryDirectory() as directory:
                r.HOME_TEST = Path(directory)
                self.assertEqual(r.records(), [])
                folder = r.HOME_TEST / '.numbat'
                folder.mkdir()
                (folder / 'records.ndjson').write_text('partial')
                import json
                (folder / 'records.ndjson.2026-12-12.1').write_text('\n'.join(map(json.dumps, [EVENT, FINDING])))
                self.assertEqual(len(self.findings(r.records())), 1)
        finally:
            r.HOME_TEST = original_home

    def test_collect_saved_contains_no_lifecycle_or_provider_entry(self):
        tree = ast.parse(Path(r.__file__).read_text())
        body = next(x for x in tree.body if isinstance(x, ast.FunctionDef) and x.name == 'complete_saved')
        calls = {ast.unparse(x.func) for x in ast.walk(body) if isinstance(x, ast.Call)}
        self.assertFalse(calls & {'batch', 'subprocess.Popen', 'administrator'})

    def test_once_only_restart_decision(self):
        self.assertEqual(r.restart_plan(False, True), 'skip')
        self.assertEqual(r.restart_plan(False, False), 'shutdown_once')
        self.assertEqual(r.restart_plan(True, False), 'observe_only')
        self.assertEqual(r.restart_plan(True, True), 'observe_only')

    def test_latest_off_or_expired_lease_cannot_fall_back(self):
        for mode in ('off', 'monitor'):
            newer = {**LEASE, 'issued_at': '2026-12-12T00:30:00Z', 'mode': mode,
                     'expires_at': '2026-12-12T00:45:00Z'}
            with self.assertRaises(r.Stop):
                r.activity_lease([LEASE, newer], '2026-12-12T01:00:00Z', BINDING)

    def test_activity_lease_has_half_open_time_bounds(self):
        self.assertEqual(r.activity_lease([LEASE], LEASE['issued_at'], BINDING), LEASE)
        with self.assertRaises(r.Stop):
            r.activity_lease([LEASE], LEASE['expires_at'], BINDING)

    def findings(self, records):
        return r.match_findings(records, SESSION, FINDING['project_path_hash'],
                               '2026-12-12T01:00:00Z', '2026-12-12T01:00:05Z', [LEASE], BINDING)

    def test_exact_new_session_hook_and_cited_real_command(self):
        results = self.findings([EVENT, FINDING])
        self.assertEqual(results[0]['lease_id'], 'lease')
        self.assertEqual(results[0]['record_id'], 'sha256:' + hashlib.sha256(
            b'trackai.security-record/2\0finding\0finding').hexdigest())

    def test_wrong_source_session_project_or_citation_never_matches(self):
        for change in ({'source_type': 'scan'}, {'session_id': 'old'}, {'source_agent': 'claude-code'},
                       {'project_path_hash': 'other'}, {'cited_event_ids': ['other']},
                       {'timestamp': '2026-12-12T00:00:00Z'}):
            with self.subTest(change=change):
                self.assertEqual(self.findings([EVENT, {**FINDING, **change}]), [])

    def test_echo_is_not_a_real_command_and_empty_initial_records_are_valid(self):
        self.assertEqual(self.findings([]), [])
        self.assertEqual(self.findings([{**EVENT, 'command': 'echo cat .env.test'}, FINDING]), [])
        self.assertEqual(self.findings([{**EVENT, 'event_id': None}, {**FINDING, 'cited_event_ids': [None]}]), [])

    def test_duplicate_rotation_records_deduplicate_and_conflict_fails(self):
        self.assertEqual(len(self.findings([EVENT, FINDING, copy.deepcopy(FINDING)])), 1)
        with self.assertRaises(r.Stop):
            self.findings([EVENT, FINDING, {**FINDING, 'detected_at': '2026-12-12T01:00:03Z'}])

    def test_readiness_requires_exact_manifest_and_target(self):
        value = {'stable_during_read': True, 'current_targets_cached_version': True,
                 'cached_bundle_digest_matches_state': True, 'cached_bundle_epoch_matches_state': True,
                 'current': {'exact_match': True}, 'cached_version': {'exact_match': True}}
        self.assertTrue(r.materialized(value))
        for field in ('stable_during_read', 'current_targets_cached_version', 'cached_bundle_digest_matches_state'):
            self.assertFalse(r.materialized({**value, field: False}))
        self.assertFalse(r.materialized({**value, 'current': {'exact_match': False}}))


if __name__ == '__main__':
    unittest.main()
