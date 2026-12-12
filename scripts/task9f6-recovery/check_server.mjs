// Ported exact SELECT/transaction discipline from Task9f6-intel-smoke/check_server.mjs.
// A separate recovery session reuses the original Note without claiming that Note
// belongs to the new read-only session. No network or DB access on import/tests.
import {readFileSync, writeFileSync, existsSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {resolve, join} from 'node:path';
import {createRequire} from 'node:module';
const ROOT = '/Users/manishmahajan/AIProjects/TrackAI-wt/Task9f6-rule-drift-gitai';
const API = '/Users/manishmahajan/AIProjects/TrackAI-wt/Task9f4a-fleet-trust';
const LIVE = join(API, 'target/task9f5-persistent/runtime');
const OUT = join(ROOT, 'target/task9f6-recovery');
const read = path => JSON.parse(readFileSync(path, 'utf8'));
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
function check(value, reason) { if (!value) throw new Error(reason); }
const instant = value => new Date(value).getTime();

export function validateInput(native, manifest, expected) {
  check(JSON.stringify(native.binding) === JSON.stringify(manifest.binding), 'staged_binding_mismatch');
  const binding = native.binding;
  for (const key of ['tenant_id', 'machine_id', 'repository_id', 'repository_url', 'bundle_digest']) {
    check(binding[key] === expected[key], 'original_binding_mismatch');
  }
  check(binding.current_epoch === 6 && native.native.epoch === 6
    && binding.binary_sha256 === 'fd23c3e5999d7807dfd836bb0e23b8b3509c8ba95e87f6fd723f635a541347b0'
    && native.native.configuration_id === binding.current_configuration_id, 'current_configuration_mismatch');
  check(native.operation === 'distinct_recovery_read_original_Note_preserved', 'recovery_operation_invalid');
  const original = native.original, action = native.action;
  check(/^[a-f0-9]{40}$/.test(original.commit) && original.note.agent === 'codex'
    && original.note.exact_session === true && UUID.test(original.original_session)
    && original.note.session_id === original.original_session && original.note.AI_file === 'smoke.py'
    && JSON.stringify(original.note.AI_lines) === '[2,3,4]' && original.note.AI_line_count === 3
    && UUID.test(action.session_id) && action.session_id !== original.original_session
    && action.session_source === 'actual_CLI_JSON' && action.shell_env_read_observed === true
    && /^[a-f0-9]{64}$/.test(action.transcript_sha256)
    && Number.isFinite(instant(action.started_at)) && instant(action.started_at) <= instant(action.ended_at), 'action_or_original_Note_invalid');
  check(Array.isArray(native.findings) && native.findings.length > 0 && native.findings.length <= 16, 'findings_required');
  const requested = new Map();
  for (const f of native.findings) {
    check(/^sha256:[a-f0-9]{64}$/.test(f.record_id) && !requested.has(f.record_id)
      && typeof f.lease_id === 'string' && f.lease_id.length > 0
      && f.source_agent === 'codex' && f.source_type === 'hook'
      && instant(action.started_at) <= instant(f.activity_at) && instant(f.activity_at) <= instant(action.ended_at)
      && instant(action.started_at) <= instant(f.occurred_at) && instant(f.occurred_at) <= instant(action.ended_at)
      && instant(f.issued_at) <= instant(f.activity_at) && instant(f.activity_at) < instant(f.expires_at)
      && instant(f.issued_at) <= instant(f.occurred_at) && instant(f.occurred_at) < instant(f.expires_at), 'finding_scope_or_time_invalid');
    requested.set(f.record_id, f);
  }
  return requested;
}

export function validateReceipts(rows, requested, binding, session) {
  const seen = new Set();
  for (const row of rows) {
    const f = requested.get(row.record_id);
    check(f && !seen.has(row.record_id), 'receipt_identity_mismatch');
    seen.add(row.record_id);
    check(row.tenant_id === binding.tenant_id && row.machine_id === binding.machine_id
      && row.repository_kind === 'enrolled' && row.repository_id === binding.repository_id
      && row.bundle_digest === binding.bundle_digest && row.lease_bundle === binding.bundle_digest
      && row.source_agent === 'codex' && row.source_type === 'hook' && row.session_id === session
      && row.rule_id === 'secrets.agent_read_env' && row.found_at_rest === false
      && row.lease_id === f.lease_id && row.lease_mode === 'monitor'
      && instant(row.issued_at) === instant(f.issued_at) && instant(row.expires_at) === instant(f.expires_at)
      && instant(row.occurred_at) === instant(f.occurred_at)
      && instant(row.issued_at) <= instant(row.occurred_at) && instant(row.occurred_at) < instant(row.expires_at), 'receipt_scope_lease_session_or_time_mismatch');
  }
  return seen.size === requested.size;
}

export async function main() {
  let pool, connection;
  try {
    const expected = read(join(LIVE, 'private/rollout/intel-ring-identity.json'));
    const native = read(join(OUT, 'native-result.json'));
    const manifest = read(join(OUT, 'staged-source.json'));
    const requested = validateInput(native, manifest, expected);
    const saved = join(OUT, 'server-result.json');
    if (existsSync(saved)) {
      const result = read(saved);
      check(result.session_id === native.action.session_id, 'saved_receipt_session_changed');
      check(validateReceipts(result.rows, requested, native.binding, native.action.session_id), 'saved_receipt_incomplete');
      console.log('Intel_recovery_exact_receipt=passed_saved_read_only');
      return;
    }
    const env = read(join(LIVE, 'private/runtime-environment.json'));
    const url = new URL(env.DATABASE_URL);
    check(['postgres:', 'postgresql:'].includes(url.protocol) && url.hostname === '127.0.0.1'
      && url.pathname === '/trackai_task9f5_founder', 'database_scope_mismatch');
    const require = createRequire(join(API, 'apps/api/package.json'));
    const {Pool} = require('pg');
    pool = new Pool({connectionString: url.href, max: 1, connectionTimeoutMillis: 5000,
      options: '-c default_transaction_read_only=on'});
    connection = await pool.connect();
    await connection.query('BEGIN READ ONLY');
    await connection.query("SET LOCAL statement_timeout = '10s'");
    const deadline = Date.now() + 90000;
    let rows;
    while (true) {
      ({rows} = await connection.query('SELECT f.tenant_id,f.machine_id,f.record_id,f.bundle_digest,'
        + 'f.repository_kind,f.repository_id,f.source_agent,f.source_type,f.session_id,f.rule_id,f.found_at_rest,f.occurred_at,'
        + 'f.lease_id,l.mode AS lease_mode,l.issued_at,l.expires_at,l.bundle_digest AS lease_bundle FROM security_findings f '
        + 'JOIN security_activation_leases l ON l.tenant_id=f.tenant_id AND l.machine_id=f.machine_id '
        + 'AND l.id::text=f.lease_id WHERE f.tenant_id=$1 AND f.machine_id=$2 AND f.record_id=ANY($3::text[]) '
        + "AND f.record_generation='v2'", [native.binding.tenant_id, native.binding.machine_id, [...requested.keys()]]));
      if (validateReceipts(rows, requested, native.binding, native.action.session_id)) break;
      check(Date.now() < deadline, 'exact_receipt_pending_normal_delivery_collect_only');
      console.log('Intel_recovery_receipt=waiting_normal_delivery');
      await new Promise(r => setTimeout(r, 10000));
    }
    await connection.query('ROLLBACK');
    writeFileSync(saved, JSON.stringify({database_operation: 'read_only', session_id: native.action.session_id, rows}, null, 2) + '\n',
      {mode: 0o600, flag: 'wx'});
    console.log('Intel_recovery_exact_receipt=passed_record_scope_session_source_bundle_activity_lease');
  } catch (error) {
    const reason = /^[a-z_]+$/.test(error.message) ? error.message : 'server_verifier_error';
    console.log('Intel_recovery_receipt=stopped_' + reason);
    process.exitCode = 1;
  } finally {
    if (connection) connection.release();
    if (pool) await pool.end();
  }
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
