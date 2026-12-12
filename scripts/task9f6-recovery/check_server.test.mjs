import test from 'node:test';
import assert from 'node:assert/strict';
import {validateInput, validateReceipts} from './check_server.mjs';
const session = '11111111-2222-3333-4444-555555555555';
const old = '66666666-7777-8888-9999-000000000000';
const binding = {tenant_id: 'tenant', machine_id: 'machine', repository_id: 'repo', repository_url: 'https://example.invalid/repo',
  bundle_digest: 'bundle', current_epoch: 6, current_configuration_id: 'config',
  binary_sha256: 'fd23c3e5999d7807dfd836bb0e23b8b3509c8ba95e87f6fd723f635a541347b0'};
const finding = {record_id: 'sha256:' + 'a'.repeat(64), lease_id: 'lease', source_agent: 'codex', source_type: 'hook',
  activity_at: '2026-12-12T01:00:01Z', occurred_at: '2026-12-12T01:00:02Z',
  issued_at: '2026-12-12T00:00:00Z', expires_at: '2026-12-12T02:00:00Z'};
const native = {binding, operation: 'distinct_recovery_read_original_Note_preserved',
  native: {epoch: 6, configuration_id: 'config'}, original: {commit: 'a'.repeat(40), original_session: old,
    note: {agent: 'codex', exact_session: true, session_id: old, AI_file: 'smoke.py', AI_lines: [2, 3, 4], AI_line_count: 3}},
  action: {session_id: session, session_source: 'actual_CLI_JSON', shell_env_read_observed: true,
    transcript_sha256: 'b'.repeat(64), started_at: '2026-12-12T01:00:00Z', ended_at: '2026-12-12T01:00:05Z'}, findings: [finding]};
const manifest = {binding};
const row = {...binding, ...finding, session_id: session, repository_kind: 'enrolled', lease_bundle: 'bundle', lease_mode: 'monitor',
  rule_id: 'secrets.agent_read_env', found_at_rest: false};
const wanted = validateInput(native, manifest, binding);
test('new read session and original Note remain separate; exact receipt required', () => {
  assert.equal(validateReceipts([row], wanted, binding, session), true);
  assert.equal(validateReceipts([], wanted, binding, session), false);
});
test('wrong exact receipt session/source/lease/scope/time cannot pass', () => {
  for (const change of [{session_id: old}, {source_type: 'scan'}, {lease_id: 'other'}, {lease_mode: 'off'},
    {tenant_id: 'other'}, {machine_id: 'other'}, {repository_id: 'other'}, {bundle_digest: 'other'},
    {lease_bundle: 'other'}, {source_agent: 'copilot'}, {occurred_at: '2026-12-12T02:00:00Z'}, {found_at_rest: true}]) {
    assert.throws(() => validateReceipts([{...row, ...change}], wanted, binding, session));
  }
  assert.throws(() => validateReceipts([row, row], wanted, binding, session));
});
test('old-session reuse, missing findings, duplicate IDs and expired activity are rejected', () => {
  for (const mutate of [x => x.action.session_id = old, x => x.findings = [],
    x => x.findings.push({...finding}), x => x.findings[0].activity_at = finding.expires_at,
    x => x.original.note.AI_lines = [1, 2, 3], x => x.native.epoch = 4]) {
    const copy = structuredClone(native); mutate(copy);
    assert.throws(() => validateInput(copy, manifest, binding));
  }
});
