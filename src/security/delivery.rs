//! Security-v2 queue delivery using the existing machine credential.

use crate::api::client::ApiContext;
use crate::error::GitAiError;
use crate::metrics::delivery::{
    MetricDeliveryHealthBinding, MetricDeliveryRuntime, MetricDeliveryRuntimeError,
};
use crate::security::activation::{SecurityLeaseContext, configured_lease_context};
use crate::security::delivery_queue::{QueuedSecurityRecord, SecurityRecordQueue, is_numbat_kind};
use crate::security::records::minimize_queued;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};

const MAX_RECORDS: usize = 500;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadHttpResponse {
    pub status: u16,
    pub retry_after_seconds: Option<u64>,
    pub body: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultEnvelope {
    schema_version: String,
    results: Vec<RecordResult>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordResult {
    record_id: String,
    result: String,
    code: Option<String>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SecurityFlushResult {
    pub delivered: usize,
    pub dropped: usize,
    pub retrying: usize,
    pub reprojected: usize,
}

/// Why no credential was returned for a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialMiss {
    /// The store refused a read and reads are paused (Keychain denial):
    /// keep the rows for the next read.
    Paused,
    /// No usable credential for this key (missing, retired, corrupt).
    Unavailable,
}

type RouteKey = (String, String, String);
type ParsedQueuedRecord = (QueuedSecurityRecord, Value);
type SecurityBatch = Vec<ParsedQueuedRecord>;

pub fn flush_security_records_with<Resolve, Upload>(
    queue: &mut SecurityRecordQueue,
    leases: &dyn SecurityLeaseContext,
    now: u64,
    mut resolve: Resolve,
    mut upload: Upload,
) -> Result<SecurityFlushResult, GitAiError>
where
    Resolve: FnMut(&MetricDeliveryHealthBinding) -> Result<String, CredentialMiss>,
    Upload:
        FnMut(&MetricDeliveryHealthBinding, &str, &Value) -> Result<UploadHttpResponse, GitAiError>,
{
    // Verification unavailable or no current lease is the off state. Preserve
    // already-minimized rows for a later verified lease, but do not put them
    // on the wire while local authorization is absent.
    if leases.current().is_none() {
        return Ok(SecurityFlushResult::default());
    }
    let records = queue.dequeue_pending(MAX_RECORDS, now)?;
    let mut routes = BTreeMap::<RouteKey, Vec<QueuedSecurityRecord>>::new();
    for record in records {
        let binding = &record.delivery_binding;
        routes
            .entry((
                binding.tenant_id.clone(),
                binding.api_base_url.clone(),
                binding.credential_key_id.clone(),
            ))
            .or_default()
            .push(record);
    }
    let mut summary = SecurityFlushResult::default();
    for records in routes.into_values() {
        let binding = records[0].delivery_binding.clone();
        let ids = records.iter().map(|record| record.id).collect::<Vec<_>>();
        let credential = match resolve(&binding) {
            Ok(credential) => credential,
            // Fail closed either way: nothing is sent. A paused store keeps
            // the rows in place with no attempt counted; a credential that is
            // gone (retired or rotated key) is final, as before, so a dead
            // route never blocks the head of the queue.
            Err(CredentialMiss::Paused) => {
                queue.release(&ids)?;
                if records.iter().any(|record| is_numbat_kind(&record.kind)) {
                    queue.record_delivery_failure(now)?;
                }
                summary.retrying += records.len();
                continue;
            }
            Err(CredentialMiss::Unavailable) => {
                queue.delete_counted(&ids, "credential_unavailable")?;
                summary.dropped += records.len();
                continue;
            }
        };
        let (batches, invalid_ids) = split_batches(records)?;
        if !invalid_ids.is_empty() {
            queue.delete_counted(&invalid_ids, "invalid_local_record")?;
            summary.dropped += invalid_ids.len();
        }
        let mut pending_batches = VecDeque::from(batches);
        while let Some(mut batch) = pending_batches.pop_front() {
            let values = batch
                .iter()
                .map(|(_, value)| value.clone())
                .collect::<Vec<_>>();
            let body = json!({"schema_version":"trackai.security-upload/2","records":values});
            let has_numbat = batch.iter().any(|(record, _)| is_numbat_kind(&record.kind));
            let response = match upload(&binding, &credential, &body) {
                Ok(response) => response,
                Err(_) => {
                    retry_batch(queue, &batch, "transport", now, None, &mut summary)?;
                    continue;
                }
            };
            let problem_code = problem_code(&response.body);
            let split_failure = (response.status == 400
                && matches!(
                    problem_code.as_deref(),
                    Some("SECURITY_V2_INVALID_BODY" | "SECURITY_V2_UNKNOWN_FIELD")
                ))
                || response.status == 413;
            if split_failure {
                if batch.len() == 1 {
                    let code = problem_code
                        .as_deref()
                        .unwrap_or("SECURITY_V2_PAYLOAD_TOO_LARGE");
                    queue.delete_counted(&[batch[0].0.id], code)?;
                    if has_numbat {
                        queue.record_upload_refusal(now, code)?;
                    }
                    summary.dropped += 1;
                } else {
                    let right = batch.split_off(batch.len() / 2);
                    pending_batches.push_front(right);
                    pending_batches.push_front(batch);
                }
                continue;
            }
            if response.status == 429 {
                retry_batch(
                    queue,
                    &batch,
                    "SECURITY_V2_RATE_LIMITED",
                    now,
                    response.retry_after_seconds,
                    &mut summary,
                )?;
                continue;
            }
            if problem_code.as_deref() == Some("SECURITY_V2_LEASE_REQUIRED") {
                retry_batch(
                    queue,
                    &batch,
                    "SECURITY_V2_LEASE_REQUIRED",
                    now,
                    None,
                    &mut summary,
                )?;
                continue;
            }
            if response.status >= 500 {
                retry_batch(queue, &batch, "server_unavailable", now, None, &mut summary)?;
                continue;
            }
            if response.status != 200
                && matches!(
                    problem_code.as_deref(),
                    Some("SECURITY_V2_LEASE_MISMATCH" | "SECURITY_V2_RECORD_CONFLICT")
                )
            {
                let ids = batch
                    .iter()
                    .map(|(record, _)| record.id)
                    .collect::<Vec<_>>();
                queue.delete_counted(&ids, problem_code.as_deref().unwrap_or("terminal"))?;
                if has_numbat {
                    queue.record_upload_refusal(
                        now,
                        problem_code.as_deref().unwrap_or("terminal"),
                    )?;
                }
                summary.dropped += ids.len();
                continue;
            }
            if response.status != 200 {
                retry_batch(queue, &batch, "invalid_response", now, None, &mut summary)?;
                continue;
            }
            let Ok(envelope) = serde_json::from_str::<ResultEnvelope>(&response.body) else {
                retry_batch(queue, &batch, "invalid_response", now, None, &mut summary)?;
                continue;
            };
            if envelope.schema_version != "trackai.security-upload-result/2"
                || envelope.results.len() != batch.len()
                || envelope
                    .results
                    .iter()
                    .zip(&batch)
                    .any(|(result, (record, _))| {
                        result.record_id != record.record_id
                            || !matches!(
                                (result.result.as_str(), result.code.as_deref()),
                                ("accepted" | "duplicate", None) | ("rejected", Some(_))
                            )
                    })
            {
                retry_batch(queue, &batch, "invalid_response", now, None, &mut summary)?;
                continue;
            }
            if has_numbat {
                queue.record_upload_ack(now)?;
            }
            // The server answered: rows parked while it was unreachable get
            // their one revival cycle, in their original queue order.
            queue.revive_unreachable_parked()?;
            for (result, (record, value)) in envelope.results.iter().zip(batch.iter()) {
                match (result.result.as_str(), result.code.as_deref()) {
                    ("accepted" | "duplicate", None) => {
                        queue.delete(&[record.id])?;
                        summary.delivered += 1;
                    }
                    ("rejected", Some("SECURITY_V2_FIELD_NOT_PERMITTED")) => {
                        let Some(current) = leases.current() else {
                            retry_one(
                                queue,
                                record,
                                "SECURITY_V2_LEASE_REQUIRED",
                                now,
                                &mut summary,
                            )?;
                            continue;
                        };
                        if let Some(minimized) = minimize_queued(value, &current.data_settings) {
                            queue.replace_projection(record.id, &minimized)?;
                            summary.reprojected += 1;
                        } else {
                            queue
                                .delete_counted(&[record.id], "SECURITY_V2_FIELD_NOT_PERMITTED")?;
                            if is_numbat_kind(&record.kind) {
                                queue.record_upload_refusal(
                                    now,
                                    "SECURITY_V2_FIELD_NOT_PERMITTED",
                                )?;
                            }
                            summary.dropped += 1;
                        }
                    }
                    (
                        "rejected",
                        Some(
                            "SECURITY_V2_LEASE_MISMATCH"
                            | "SECURITY_V2_RECORD_CONFLICT"
                            | "SECURITY_V2_INVALID_BODY"
                            | "SECURITY_V2_UNKNOWN_FIELD",
                        ),
                    ) => {
                        queue.delete_counted(&[record.id], result.code.as_deref().unwrap())?;
                        if is_numbat_kind(&record.kind) {
                            queue.record_upload_refusal(now, result.code.as_deref().unwrap())?;
                        }
                        summary.dropped += 1;
                    }
                    _ => {
                        retry_one(queue, record, "invalid_response", now, &mut summary)?;
                    }
                }
            }
        }
    }
    Ok(summary)
}

fn retry_batch(
    queue: &mut SecurityRecordQueue,
    batch: &[ParsedQueuedRecord],
    code: &str,
    now: u64,
    retry_after: Option<u64>,
    summary: &mut SecurityFlushResult,
) -> Result<(), GitAiError> {
    let ids = batch
        .iter()
        .map(|(record, _)| record.id)
        .collect::<Vec<_>>();
    let finalized = queue.mark_retry(&ids, code, now, retry_after)?;
    if batch.iter().any(|(record, _)| is_numbat_kind(&record.kind)) {
        queue.record_delivery_failure(now)?;
    }
    summary.retrying += ids.len() - finalized;
    summary.dropped += finalized;
    Ok(())
}

fn retry_one(
    queue: &mut SecurityRecordQueue,
    record: &QueuedSecurityRecord,
    code: &str,
    now: u64,
    summary: &mut SecurityFlushResult,
) -> Result<(), GitAiError> {
    let finalized = queue.mark_retry(&[record.id], code, now, None)?;
    if is_numbat_kind(&record.kind) {
        queue.record_delivery_failure(now)?;
    }
    summary.retrying += 1 - finalized;
    summary.dropped += finalized;
    Ok(())
}

fn split_batches(
    records: Vec<QueuedSecurityRecord>,
) -> Result<(Vec<SecurityBatch>, Vec<i64>), GitAiError> {
    let mut batches = Vec::new();
    let mut current = SecurityBatch::new();
    let mut invalid_ids = Vec::new();
    for record in records {
        let Ok(value) = serde_json::from_str::<Value>(&record.projection_json) else {
            invalid_ids.push(record.id);
            continue;
        };
        let mut candidate = current
            .iter()
            .map(|(_, value)| value.clone())
            .collect::<Vec<_>>();
        candidate.push(value.clone());
        let bytes = serde_json::to_vec(
            &json!({"schema_version":"trackai.security-upload/2","records":candidate}),
        )?
        .len();
        if (!current.is_empty() && bytes > MAX_BODY_BYTES) || current.len() == MAX_RECORDS {
            batches.push(std::mem::take(&mut current));
        }
        let single_bytes = serde_json::to_vec(
            &json!({"schema_version":"trackai.security-upload/2","records":[&value]}),
        )?
        .len();
        if single_bytes > MAX_BODY_BYTES {
            invalid_ids.push(record.id);
            continue;
        }
        current.push((record, value));
    }
    if !current.is_empty() {
        batches.push(current);
    }
    Ok((batches, invalid_ids))
}

fn problem_code(body: &str) -> Option<String> {
    serde_json::from_str::<Value>(body)
        .ok()?
        .get("code")?
        .as_str()
        .map(str::to_owned)
}

pub fn upload_security_records(
    binding: &MetricDeliveryHealthBinding,
    credential: &str,
    body: &Value,
) -> Result<UploadHttpResponse, GitAiError> {
    let url = format!(
        "{}/worker/security/v2/records",
        binding.api_base_url.trim_end_matches('/')
    );
    let body = serde_json::to_string(body)?;
    let (_agent, request) = ApiContext::http_post(&url, Some(30));
    let response = request
        .header("Content-Type", "application/json")
        .header("X-API-Key", credential)
        .send(&body)
        .map_err(|error| GitAiError::Generic(format!("security upload failed: {error}")))?;
    let status = response.status().as_u16();
    let retry_after_seconds = response
        .headers()
        .get("Retry-After")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok());
    let mut body = response.into_body();
    let body = body
        .read_to_string()
        .map_err(|error| GitAiError::Generic(format!("security response failed: {error}")))?;
    Ok(UploadHttpResponse {
        status,
        retry_after_seconds,
        body,
    })
}

pub fn flush_configured_security_records(now: u64) -> Result<SecurityFlushResult, GitAiError> {
    let Some(runtime) = MetricDeliveryRuntime::load_optional_default()
        .map_err(|error| GitAiError::Generic(error.to_string()))?
    else {
        return Ok(SecurityFlushResult::default());
    };
    let config = crate::daemon::DaemonConfig::from_env_or_default_paths()?;
    let path = config.internal_dir.join("security-findings.db");
    if !path.try_exists()? {
        return Ok(SecurityFlushResult::default());
    }
    let mut queue = SecurityRecordQueue::open_at_path(&path)?;
    flush_security_records_with(
        &mut queue,
        configured_lease_context(),
        now,
        |binding| {
            runtime
                .credential_for_health_binding(binding)
                .map_err(|error| credential_miss(&error))
        },
        upload_security_records,
    )
}

/// A refused read (however long the person took to answer) or an active pause
/// keeps the rows; only a credential that is really absent ends them.
fn credential_miss(error: &MetricDeliveryRuntimeError) -> CredentialMiss {
    if matches!(error, MetricDeliveryRuntimeError::CredentialLocked { .. })
        || crate::auth::machine_credentials::native_credential_reads_paused()
    {
        CredentialMiss::Paused
    } else {
        CredentialMiss::Unavailable
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::activation::{LeaseSnapshot, UnavailableLeaseContext};
    use crate::security::records::{ProjectedRecord, SecurityDataSettings};
    use crate::security::tail::{FileIdentity, TailRead};
    use chrono::{NaiveDate, TimeZone, Utc};
    use std::collections::BTreeMap;

    #[test]
    fn a_refused_credential_read_keeps_rows_and_a_missing_one_does_not() {
        let key_id = || "company-a-key-id".to_string();
        assert_eq!(
            credential_miss(&MetricDeliveryRuntimeError::CredentialLocked { key_id: key_id() }),
            CredentialMiss::Paused
        );
        if !crate::auth::machine_credentials::native_credential_reads_paused() {
            assert_eq!(
                credential_miss(&MetricDeliveryRuntimeError::CredentialNotFound {
                    key_id: key_id()
                }),
                CredentialMiss::Unavailable
            );
        }
    }

    struct Lease(SecurityDataSettings);
    impl SecurityLeaseContext for Lease {
        fn current(&self) -> Option<LeaseSnapshot> {
            Some(LeaseSnapshot {
                lease_id: "lease".into(),
                bundle_digest: "a".repeat(64),
                issued_at: Utc.timestamp_opt(0, 0).unwrap(),
                expires_at: Utc.timestamp_opt(4_000_000_000, 0).unwrap(),
                data_settings: self.0.clone(),
            })
        }
        fn lease_at(&self, at: chrono::DateTime<Utc>) -> Option<LeaseSnapshot> {
            self.current()
                .filter(|lease| lease.issued_at <= at && at < lease.expires_at)
        }
        fn issued(&self, _lease_id: &str) -> Option<LeaseSnapshot> {
            self.current()
        }
    }

    fn binding() -> MetricDeliveryHealthBinding {
        MetricDeliveryHealthBinding {
            tenant_id: "tenant".into(),
            api_base_url: "https://trackai.example".into(),
            credential_key_id: "ABCDEFGHIJKLMNOP".into(),
        }
    }

    fn queue_with(values: Vec<Value>) -> (tempfile::TempDir, SecurityRecordQueue) {
        let temp = tempfile::TempDir::new().unwrap();
        let mut queue = SecurityRecordQueue::open_at_path(&temp.path().join("queue.db")).unwrap();
        let records = values
            .into_iter()
            .enumerate()
            .map(|(index, mut json)| {
                let record_id = format!("sha256:{index:064x}");
                json.as_object_mut()
                    .unwrap()
                    .insert("record_id".into(), json!(record_id));
                ProjectedRecord {
                    kind: json["kind"].as_str().unwrap().into(),
                    record_id,
                    lease_id: "lease".into(),
                    json,
                }
            })
            .collect::<Vec<_>>();
        let binding = binding();
        let refs = records
            .iter()
            .map(|record| (record, &binding))
            .collect::<Vec<_>>();
        queue
            .commit_poll(
                &TailRead {
                    identity: FileIdentity {
                        device: 1,
                        inode: 1,
                    },
                    reset: false,
                    start_offset: 0,
                    next_offset: 1,
                    partial_len: 0,
                    file_len: 1,
                    reached_eof: true,
                    entries: vec![],
                },
                NaiveDate::from_ymd_opt(2026, 10, 17).unwrap(),
                &refs,
                &BTreeMap::new(),
                10,
                crate::security::delivery_queue::TailHealthObservation::default(),
            )
            .unwrap();
        (temp, queue)
    }

    #[test]
    fn accepted_duplicate_and_every_terminal_code_delete_rows() {
        let (_temp, mut queue) = queue_with(vec![
            json!({"kind":"finding"}),
            json!({"kind":"scan_summary"}),
            json!({"kind":"permission_event"}),
            json!({"kind":"enforcement"}),
            json!({"kind":"security_status"}),
            json!({"kind":"agent_inventory"}),
        ]);
        let result=flush_security_records_with(
            &mut queue,&Lease(SecurityDataSettings::ALL_OFF),10,|_| Ok("credential".into()),
            |_,_,body| Ok(UploadHttpResponse { status:200,retry_after_seconds:None,body:json!({"schema_version":"trackai.security-upload-result/2","results":[
                {"record_id":body["records"][0]["record_id"],"result":"accepted"},
                {"record_id":body["records"][1]["record_id"],"result":"duplicate"},
                {"record_id":body["records"][2]["record_id"],"result":"rejected","code":"SECURITY_V2_LEASE_MISMATCH"},
                {"record_id":body["records"][3]["record_id"],"result":"rejected","code":"SECURITY_V2_RECORD_CONFLICT"},
                {"record_id":body["records"][4]["record_id"],"result":"rejected","code":"SECURITY_V2_INVALID_BODY"},
                {"record_id":body["records"][5]["record_id"],"result":"rejected","code":"SECURITY_V2_UNKNOWN_FIELD"}
            ]}).to_string() })
        ).unwrap();
        assert_eq!(result.delivered, 2);
        assert_eq!(result.dropped, 4);
        assert!(queue.dequeue_pending(500, 10_000).unwrap().is_empty());
        let evidence = queue.health_evidence(10).unwrap();
        assert_eq!(evidence.last_acked_at, Some(10));
        assert_eq!(
            evidence.last_refusal_code.as_deref(),
            Some("SECURITY_V2_RECORD_CONFLICT")
        );
    }

    #[test]
    fn field_not_permitted_only_deletes_from_minimized_projection() {
        let record_id = format!("sha256:{:064x}", 0);
        let (_temp, mut queue) = queue_with(vec![json!({
            "kind":"finding","record_id":record_id,
            "observed_command":"redacted","observed_url":"https://example.invalid",
            "endpoint":{"hostname":"host","username":"user"}
        })]);
        let result=flush_security_records_with(
            &mut queue,&Lease(SecurityDataSettings::ALL_OFF),10,|_| Ok("credential".into()),
            |_,_,body| Ok(UploadHttpResponse { status:200,retry_after_seconds:None,body:json!({"schema_version":"trackai.security-upload-result/2","results":[{
                "record_id":body["records"][0]["record_id"],"result":"rejected","code":"SECURITY_V2_FIELD_NOT_PERMITTED"
            }]}).to_string() })
        ).unwrap();
        assert_eq!(result.reprojected, 1);
        let rows = queue.dequeue_pending(500, 10).unwrap();
        let value: Value = serde_json::from_str(&rows[0].projection_json).unwrap();
        assert_eq!(value["record_id"], record_id);
        for key in ["observed_command", "observed_url", "endpoint"] {
            assert!(value.get(key).is_none());
        }
    }

    #[test]
    fn lease_required_server_error_and_rate_limit_retry() {
        for (status, retry_after) in [(403, None), (503, None), (429, Some(17))] {
            let (_temp, mut queue) = queue_with(vec![json!({"kind":"scan_summary"})]);
            let result = flush_security_records_with(
                &mut queue,
                &Lease(SecurityDataSettings::ALL_OFF),
                10,
                |_| Ok("credential".into()),
                |_, _, _| {
                    Ok(UploadHttpResponse {
                        status,
                        retry_after_seconds: retry_after,
                        body: if status == 403 {
                            json!({"code":"SECURITY_V2_LEASE_REQUIRED"}).to_string()
                        } else {
                            "{}".into()
                        },
                    })
                },
            )
            .unwrap();
            assert_eq!(result.retrying, 1);
            assert_eq!(queue.dequeue_pending(500, 1000).unwrap().len(), 1);
        }
    }

    #[test]
    fn field_not_permitted_drops_indicator_when_urls_are_off() {
        let (_temp, mut queue) = queue_with(vec![json!({
            "kind":"indicator","type":"domain","value":"example.invalid"
        })]);
        let result = flush_security_records_with(
            &mut queue,
            &Lease(SecurityDataSettings::ALL_OFF),
            10,
            |_| Ok("credential".into()),
            |_, _, body| {
                Ok(UploadHttpResponse {
                    status: 200,
                    retry_after_seconds: None,
                    body: json!({"schema_version":"trackai.security-upload-result/2","results":[{
                        "record_id":body["records"][0]["record_id"],
                        "result":"rejected","code":"SECURITY_V2_FIELD_NOT_PERMITTED"
                    }]})
                    .to_string(),
                })
            },
        )
        .unwrap();
        assert_eq!(result.dropped, 1);
        assert!(queue.dequeue_pending(500, 10).unwrap().is_empty());
    }

    #[test]
    fn unavailable_lease_context_sends_nothing_and_preserves_queue() {
        let (_temp, mut queue) = queue_with(vec![json!({"kind":"scan_summary"})]);
        let mut upload_called = false;
        let result = flush_security_records_with(
            &mut queue,
            &UnavailableLeaseContext,
            10,
            |_| Ok("credential".into()),
            |_, _, _| {
                upload_called = true;
                unreachable!()
            },
        )
        .unwrap();
        assert_eq!(result, SecurityFlushResult::default());
        assert!(!upload_called);
        assert_eq!(queue.dequeue_pending(500, 10).unwrap().len(), 1);
    }

    #[test]
    fn malformed_success_envelope_never_deletes_a_durable_row() {
        for response_body in [
            json!({"results":[]}),
            json!({
                "schema_version":"trackai.security-upload-result/2",
                "results":[],
                "unknown":true
            }),
        ] {
            let (_temp, mut queue) = queue_with(vec![json!({"kind":"scan_summary"})]);
            let result = flush_security_records_with(
                &mut queue,
                &Lease(SecurityDataSettings::ALL_OFF),
                10,
                |_| Ok("credential".into()),
                |_, _, _| {
                    Ok(UploadHttpResponse {
                        status: 200,
                        retry_after_seconds: None,
                        body: response_body.to_string(),
                    })
                },
            )
            .unwrap();
            assert_eq!(result.retrying, 1);
            assert_eq!(queue.dequeue_pending(500, 1_000).unwrap().len(), 1);
        }
    }

    #[test]
    fn whole_request_failure_isolates_one_bad_record_and_delivers_the_rest() {
        let values = (0..500)
            .map(|_| json!({"kind":"scan_summary"}))
            .collect::<Vec<_>>();
        let bad_record_id = format!("sha256:{:064x}", 247);
        let (_temp, mut queue) = queue_with(values);

        let result = flush_security_records_with(
            &mut queue,
            &Lease(SecurityDataSettings::ALL_OFF),
            10,
            |_| Ok("credential".into()),
            |_, _, body| {
                let records = body["records"].as_array().unwrap();
                if records
                    .iter()
                    .any(|record| record["record_id"] == bad_record_id)
                {
                    return Ok(UploadHttpResponse {
                        status: 400,
                        retry_after_seconds: None,
                        body: json!({"code":"SECURITY_V2_INVALID_BODY"}).to_string(),
                    });
                }
                Ok(UploadHttpResponse {
                    status: 200,
                    retry_after_seconds: None,
                    body: json!({
                        "schema_version":"trackai.security-upload-result/2",
                        "results": records.iter().map(|record| json!({
                            "record_id":record["record_id"],
                            "result":"accepted"
                        })).collect::<Vec<_>>()
                    })
                    .to_string(),
                })
            },
        )
        .unwrap();

        assert_eq!(result.delivered, 499);
        assert_eq!(result.dropped, 1);
        assert_eq!(result.retrying, 0);
        assert!(queue.dequeue_pending(500, 10_000).unwrap().is_empty());
        assert_eq!(queue.counter("terminal:SECURITY_V2_INVALID_BODY"), 1);
    }

    #[test]
    fn payload_too_large_splits_and_drops_only_a_bad_singleton() {
        let bad_record_id = format!("sha256:{:064x}", 1);
        let (_temp, mut queue) = queue_with(vec![
            json!({"kind":"scan_summary"}),
            json!({"kind":"scan_summary"}),
        ]);

        let result = flush_security_records_with(
            &mut queue,
            &Lease(SecurityDataSettings::ALL_OFF),
            10,
            |_| Ok("credential".into()),
            |_, _, body| {
                let records = body["records"].as_array().unwrap();
                if records
                    .iter()
                    .any(|record| record["record_id"] == bad_record_id)
                {
                    return Ok(UploadHttpResponse {
                        status: 413,
                        retry_after_seconds: None,
                        body: json!({"code":"SECURITY_V2_PAYLOAD_TOO_LARGE"}).to_string(),
                    });
                }
                Ok(UploadHttpResponse {
                    status: 200,
                    retry_after_seconds: None,
                    body: json!({
                        "schema_version":"trackai.security-upload-result/2",
                        "results":[{
                            "record_id":records[0]["record_id"],
                            "result":"accepted"
                        }]
                    })
                    .to_string(),
                })
            },
        )
        .unwrap();

        assert_eq!(result.delivered, 1);
        assert_eq!(result.dropped, 1);
        assert_eq!(result.retrying, 0);
        assert!(queue.dequeue_pending(500, 10_000).unwrap().is_empty());
        assert_eq!(queue.counter("terminal:SECURITY_V2_PAYLOAD_TOO_LARGE"), 1);
    }

    fn accept_all(body: &Value) -> UploadHttpResponse {
        let results = body["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|record| json!({"record_id":record["record_id"],"result":"accepted"}))
            .collect::<Vec<_>>();
        UploadHttpResponse {
            status: 200,
            retry_after_seconds: None,
            body: json!({"schema_version":"trackai.security-upload-result/2","results":results})
                .to_string(),
        }
    }

    fn fail_until_exhausted(
        queue: &mut SecurityRecordQueue,
        start: u64,
        mut response: impl FnMut() -> Result<UploadHttpResponse, GitAiError>,
    ) -> (u64, SecurityFlushResult) {
        let mut now = start;
        let mut last = SecurityFlushResult::default();
        for _ in 0..6 {
            now += 10_000;
            last = flush_security_records_with(
                queue,
                &Lease(SecurityDataSettings::ALL_OFF),
                now,
                |_| Ok("credential".into()),
                |_, _, _| response(),
            )
            .unwrap();
        }
        (now, last)
    }

    fn extra_finding(queue: &SecurityRecordQueue, index: u64, at: u64) -> String {
        let record_id = format!("sha256:{index:064x}");
        let record = ProjectedRecord {
            kind: "finding".into(),
            record_id: record_id.clone(),
            lease_id: "lease".into(),
            json: json!({"kind":"finding","record_id":record_id}),
        };
        queue.enqueue_generated(&record, &binding(), at).unwrap();
        record_id
    }

    #[test]
    fn transport_parked_rows_get_one_revival_cycle_after_the_server_returns() {
        let (_temp, mut queue) =
            queue_with(vec![json!({"kind":"finding"}), json!({"kind":"finding"})]);
        let (now, _) = fail_until_exhausted(&mut queue, 10, || {
            Err(GitAiError::Generic("offline".into()))
        });
        assert!(
            queue
                .dequeue_pending(500, u64::MAX >> 2)
                .unwrap()
                .is_empty()
        );
        let evidence = queue.health_evidence(now).unwrap();
        assert_eq!(evidence.parked_numbat_rows, 2);
        assert_eq!(
            queue.counter("exhausted:transport"),
            0,
            "parked, not dropped"
        );

        // The server is back: a newer row is delivered, which revives both.
        let newer = extra_finding(&queue, 9, now);
        let mut sent = Vec::new();
        let mut deliver = |queue: &mut SecurityRecordQueue, now: u64| {
            flush_security_records_with(
                queue,
                &Lease(SecurityDataSettings::ALL_OFF),
                now,
                |_| Ok("credential".into()),
                |_, _, body| {
                    sent.push(
                        body["records"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|record| record["record_id"].as_str().unwrap().to_string())
                            .collect::<Vec<_>>(),
                    );
                    Ok(accept_all(body))
                },
            )
            .unwrap()
        };
        assert_eq!(deliver(&mut queue, now + 1).delivered, 1);
        assert_eq!(queue.health_evidence(now).unwrap().parked_numbat_rows, 0);
        assert_eq!(deliver(&mut queue, now + 2).delivered, 2);
        assert_eq!(
            sent,
            vec![
                vec![newer],
                vec![format!("sha256:{:064x}", 0), format!("sha256:{:064x}", 1)]
            ],
            "revived rows keep their original order and IDs"
        );
        assert!(
            queue
                .dequeue_pending(500, u64::MAX >> 2)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_revived_row_that_parks_again_stays_as_reported_backlog() {
        let (_temp, mut queue) = queue_with(vec![json!({"kind":"finding"})]);
        let offline = || Err(GitAiError::Generic("offline".into()));
        let (now, _) = fail_until_exhausted(&mut queue, 10, offline);
        assert_eq!(queue.revive_unreachable_parked().unwrap(), 1);
        let (now, _) = fail_until_exhausted(&mut queue, now, offline);
        assert_eq!(
            queue.revive_unreachable_parked().unwrap(),
            0,
            "one cycle only"
        );

        extra_finding(&queue, 9, now);
        let result = flush_security_records_with(
            &mut queue,
            &Lease(SecurityDataSettings::ALL_OFF),
            now + 1,
            |_| Ok("credential".into()),
            |_, _, body| Ok(accept_all(body)),
        )
        .unwrap();
        assert_eq!(result.delivered, 1);
        let evidence = queue.health_evidence(now + 1).unwrap();
        assert_eq!(evidence.parked_numbat_rows, 1);
        assert_eq!(
            crate::security::health::forwarder_ack_state(
                chrono::DateTime::from_timestamp(now as i64 + 1, 0).unwrap(),
                &evidence
            ),
            crate::security::health::ForwarderAckState::Backlog { rows: 1 }
        );
    }

    #[test]
    fn rows_refused_until_attempts_run_out_reach_a_counted_final_state() {
        for (status, body, code) in [
            (
                403,
                json!({"code":"SECURITY_V2_LEASE_REQUIRED"}).to_string(),
                "SECURITY_V2_LEASE_REQUIRED",
            ),
            (200, "not json".to_string(), "invalid_response"),
        ] {
            let (_temp, mut queue) = queue_with(vec![json!({"kind":"finding"})]);
            let (_, last) = fail_until_exhausted(&mut queue, 10, || {
                Ok(UploadHttpResponse {
                    status,
                    retry_after_seconds: None,
                    body: body.clone(),
                })
            });
            assert_eq!(last.dropped, 1, "{code}");
            assert_eq!(last.retrying, 0, "{code}");
            assert_eq!(queue.counter(&format!("exhausted:{code}")), 1);
            let evidence = queue.health_evidence(100_000).unwrap();
            assert_eq!(evidence.oldest_numbat_queued_at, None);
            assert_eq!(
                evidence.last_refusal_code.as_deref(),
                Some(format!("exhausted:{code}").as_str())
            );
            assert_eq!(queue.revive_unreachable_parked().unwrap(), 0);
        }
    }

    #[test]
    fn server_errors_park_as_unreachable_not_as_lease_required() {
        let (_temp, mut queue) = queue_with(vec![json!({"kind":"finding"})]);
        fail_until_exhausted(&mut queue, 10, || {
            Ok(UploadHttpResponse {
                status: 503,
                retry_after_seconds: None,
                body: "{}".into(),
            })
        });
        assert_eq!(queue.counter("exhausted:server_unavailable"), 0);
        assert_eq!(
            queue.health_evidence(100_000).unwrap().parked_numbat_rows,
            1
        );
        assert_eq!(queue.revive_unreachable_parked().unwrap(), 1);
    }

    #[test]
    fn paused_credential_sends_nothing_and_keeps_rows_in_place() {
        let (_temp, mut queue) = queue_with(vec![json!({"kind":"finding"})]);
        let result = flush_security_records_with(
            &mut queue,
            &Lease(SecurityDataSettings::ALL_OFF),
            10,
            |_| Err(CredentialMiss::Paused),
            |_, _, _| unreachable!("no credential means no upload"),
        )
        .unwrap();
        assert_eq!(result.dropped, 0);
        assert_eq!(queue.counter("terminal:credential_unavailable"), 0);
        let evidence = queue.health_evidence(10).unwrap();
        assert_eq!(evidence.last_failure_at, Some(10));
        assert_eq!(evidence.undelivered_numbat_rows, 0, "no attempt is counted");
        assert_eq!(
            queue
                .health_evidence(10 + 86_401)
                .unwrap()
                .undelivered_numbat_rows,
            1,
            "a row waiting over 24 h is undelivered even untried"
        );
        let rows = queue.dequeue_pending(500, 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].attempts, 0);
    }

    #[test]
    fn retired_credential_route_is_final_and_never_blocks_newer_rows() {
        let (_temp, mut queue) = queue_with(vec![json!({"kind":"finding"})]);
        let result = flush_security_records_with(
            &mut queue,
            &Lease(SecurityDataSettings::ALL_OFF),
            10,
            |_| Err(CredentialMiss::Unavailable),
            |_, _, _| unreachable!("no credential means no upload"),
        )
        .unwrap();
        assert_eq!(result.dropped, 1);
        assert_eq!(queue.counter("terminal:credential_unavailable"), 1);
        assert!(queue.dequeue_pending(500, 10).unwrap().is_empty());
    }
}
