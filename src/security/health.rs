//! Conservative Endpoint security posture snapshots.

use crate::error::GitAiError;
use crate::metrics::delivery::MetricDeliveryHealthBinding;
use crate::security::activation::{SecurityLeaseContext, configured_lease_context};
use crate::security::delivery_queue::{SecurityHealthEvidence, SecurityRecordQueue};
use crate::security::policy_apply::{MANAGED_AGENT_MAP, NUMBAT_ADMIN_BINARY};
use crate::security::records::project_security_status;
use crate::security::shipper::configured_records_path;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value, json};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

const STATUS_INTERVAL_SECONDS: i64 = 3_600;
static LAST_STATUS_AT: Mutex<i64> = Mutex::new(0);

fn managed_agents() -> impl Iterator<Item = (&'static str, &'static str)> {
    MANAGED_AGENT_MAP.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        Some((fields.next()?, fields.next()?))
    })
}

fn hook_status(binary: &Path, agent: &str) -> Option<bool> {
    let output = Command::new(binary)
        .args(["hook", "status", "--agent", agent, "--managed"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let status = String::from_utf8(output.stdout).ok()?;
    match status.split_whitespace().nth(1) {
        Some("installed") => Some(true),
        Some("not-installed" | "drifted") => Some(false),
        _ => None,
    }
}

fn numbat_version(binary: &Path) -> String {
    Command::new(binary)
        .arg("version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|value| value.trim().chars().take(64).collect())
        .filter(|value: &String| !value.is_empty())
        .unwrap_or_else(|| "unavailable".into())
}

fn last_record_at(path: &Path) -> Option<String> {
    let metadata = fs::metadata(path).ok()?;
    if metadata.len() == 0 {
        return None;
    }
    let written = DateTime::<Utc>::from(metadata.modified().ok()?);
    Some(written.to_rfc3339_opts(SecondsFormat::Secs, true))
}

/// Local forwarder state, finer than the upload contract's three values.
///
/// - `Ok`: a Numbat row was acknowledged in the last 24 h and no row has
///   failed delivery since.
/// - `Idle`: nothing to forward yet; no row is waiting and none was
///   acknowledged in the last 24 h.
/// - `Backlog`: newer rows are acknowledged (in the last 24 h), but `rows`
///   older or previously failed rows are still queued or parked.
/// - `Failed`: current delivery is failing: the server refused a row, or a
///   delivery attempt failed (unreachable, rate limited, unreadable answer,
///   credential unavailable) after the last acknowledgement while rows wait, or
///   old rows wait and nothing was acknowledged in the last 24 h.
///
/// A row that has never been tried yet (queued since the last flush) is not
/// counted as undelivered; every row that failed at least once, or has waited
/// over 24 h, is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwarderAckState {
    Ok,
    Idle,
    Backlog { rows: u64 },
    Failed,
}

impl ForwarderAckState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Idle => "idle",
            Self::Backlog { .. } => "backlog",
            Self::Failed => "failed",
        }
    }

    /// The frozen security-v2 contract allows only `ok`, `failed` and
    /// `unavailable`. Idle is not an observation of a working forwarder, and a
    /// backlog is never `ok`, so the upload keeps the conservative value.
    pub fn wire_value(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Idle => "unavailable",
            Self::Backlog { .. } | Self::Failed => "failed",
        }
    }
}

pub fn forwarder_ack_state(
    now: DateTime<Utc>,
    evidence: &SecurityHealthEvidence,
) -> ForwarderAckState {
    let now = now.timestamp();
    let acked = evidence.last_acked_at;
    let after_ack = |at: i64| acked.is_none_or(|acked| at > acked);
    let refused =
        evidence.last_refusal_code.is_some() && evidence.last_refusal_at.is_some_and(after_ack);
    let waiting = evidence.oldest_numbat_queued_at.is_some();
    let failing = waiting && evidence.last_failure_at.is_some_and(after_ack);
    if refused || failing {
        return ForwarderAckState::Failed;
    }
    let old_rows = evidence
        .oldest_numbat_queued_at
        .is_some_and(|queued| now.saturating_sub(queued) > 86_400);
    let recent_ack = acked.is_some_and(|at| at >= now.saturating_sub(86_400) && at <= now);
    if old_rows || evidence.undelivered_numbat_rows > 0 {
        return if recent_ack {
            ForwarderAckState::Backlog {
                rows: evidence.undelivered_numbat_rows,
            }
        } else {
            ForwarderAckState::Failed
        };
    }
    if recent_ack {
        ForwarderAckState::Ok
    } else {
        ForwarderAckState::Idle
    }
}

/// Local-only forwarder state for `git-ai fleet security status`. Never
/// uploaded and never logged: health stays on the machine.
pub fn configured_forwarder_ack(
    now: DateTime<Utc>,
) -> Result<(ForwarderAckState, SecurityHealthEvidence), GitAiError> {
    let config = crate::daemon::DaemonConfig::from_env_or_default_paths()?;
    let path = config.internal_dir.join("security-findings.db");
    let evidence = if path.try_exists()? {
        SecurityRecordQueue::open_at_path(&path)?.health_evidence(now.timestamp().max(0) as u64)?
    } else {
        SecurityHealthEvidence::default()
    };
    Ok((forwarder_ack_state(now, &evidence), evidence))
}

pub fn build_security_status(
    now: DateTime<Utc>,
    binary: &Path,
    records: &Path,
    lease_id: &str,
    active_bundle_digest: Option<&str>,
    installed_at: Option<i64>,
    evidence: &SecurityHealthEvidence,
) -> Map<String, Value> {
    let statuses = managed_agents()
        .map(|(agent, source)| (source, hook_status(binary, agent)))
        .collect::<Vec<_>>();
    let wired = statuses
        .iter()
        .filter_map(|(source, status)| (*status == Some(true)).then_some(*source))
        .collect::<Vec<_>>();
    let hook_layer = if statuses.iter().any(|(_, status)| *status == Some(false)) {
        "failed"
    } else if statuses.iter().all(|(_, status)| *status == Some(true)) {
        "ok"
    } else {
        "unavailable"
    };
    let active_digest = active_bundle_digest
        .filter(|digest| digest.len() == 64)
        .map_or(Value::Null, |digest| json!(digest));
    let recent = |timestamp: i64| {
        timestamp >= now.timestamp().saturating_sub(86_400) && timestamp <= now.timestamp()
    };
    let file_modified_at = fs::metadata(records)
        .ok()
        .and_then(|metadata| metadata.modified().ok())
        .map(|modified| DateTime::<Utc>::from(modified).timestamp());
    let local_record = if evidence
        .last_valid_record_at
        .is_some_and(|at| recent(at) && installed_at.is_some_and(|installed| at >= installed))
    {
        "ok"
    } else if evidence.last_rejected_record_at.is_some_and(|at| {
        recent(at)
            && installed_at.is_some_and(|installed| {
                at >= installed && file_modified_at.is_some_and(|modified| modified >= installed)
            })
    }) {
        "failed"
    } else {
        "unavailable"
    };
    let forwarder_ack = forwarder_ack_state(now, evidence).wire_value();
    let fields = json!({
        "observed_at": now.to_rfc3339_opts(SecondsFormat::Millis, true),
        "numbat_version": numbat_version(binary),
        "wired_agents": wired,
        "active_bundle_digest": active_digest,
        "lease_id": lease_id,
        "last_record_at": last_record_at(records),
        "health": {
            "hook_status": hook_layer,
            // No agent-independent API proves an installed hook is effective.
            "agent_effective_view": "unavailable",
            "local_record": local_record,
            "forwarder_ack": forwarder_ack
        }
    });
    fields.as_object().cloned().expect("status fields object")
}

pub fn queue_configured_security_status(
    now: DateTime<Utc>,
    after_apply: bool,
    binding: Option<&MetricDeliveryHealthBinding>,
) -> Result<(), GitAiError> {
    let Some(binding) = binding else {
        return Ok(());
    };
    let Some(lease) = configured_lease_context().lease_at(now) else {
        return Ok(());
    };
    let mut last = LAST_STATUS_AT
        .lock()
        .map_err(|_| GitAiError::Generic("security status lock poisoned".into()))?;
    if !after_apply && now.timestamp() < last.saturating_add(STATUS_INTERVAL_SECONDS) {
        return Ok(());
    }
    let config = crate::daemon::DaemonConfig::from_env_or_default_paths()?;
    fs::create_dir_all(&config.internal_dir)?;
    let queue =
        SecurityRecordQueue::open_at_path(&config.internal_dir.join("security-findings.db"))?;
    let active_digest = lease.bundle_digest.get(..12).and_then(|prefix| {
        fs::read_link(config.internal_dir.join("security/rules/current"))
            .ok()
            .and_then(|target| {
                target
                    .file_name()
                    .and_then(|name| name.to_str())
                    .filter(|name| name.ends_with(prefix))
                    .map(|_| lease.bundle_digest.as_str())
            })
    });
    let fields = build_security_status(
        now,
        Path::new(NUMBAT_ADMIN_BINARY),
        &configured_records_path()?,
        &lease.lease_id,
        active_digest,
        fs::read_to_string(config.internal_dir.join("security/hooks-installed-at"))
            .ok()
            .and_then(|value| value.trim().parse::<i64>().ok()),
        &queue.health_evidence(now.timestamp().max(0) as u64)?,
    );
    let record = project_security_status(fields)
        .ok_or_else(|| GitAiError::Generic("security status projection failed".into()))?;
    queue.enqueue_generated(&record, binding, now.timestamp().max(0) as u64)?;
    *last = now.timestamp();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_map_is_unique_and_matches_bundle_sources() {
        let pairs = managed_agents().collect::<Vec<_>>();
        assert_eq!(
            pairs,
            vec![
                ("claude", "claude-code"),
                ("codex", "codex"),
                ("cursor", "cursor"),
                ("gemini", "gemini-cli"),
                ("copilot", "copilot"),
            ]
        );
    }

    #[test]
    fn unknown_layers_are_not_reported_healthy() {
        let temp = tempfile::tempdir().unwrap();
        let fields = build_security_status(
            Utc::now(),
            &temp.path().join("missing-numbat"),
            &temp.path().join("missing-records"),
            "lease",
            Some(&"a".repeat(64)),
            None,
            &SecurityHealthEvidence::default(),
        );
        let health = &fields["health"];
        assert_eq!(health["hook_status"], "unavailable");
        assert_eq!(health["agent_effective_view"], "unavailable");
        assert_eq!(health["local_record"], "unavailable");
        assert_eq!(health["forwarder_ack"], "unavailable");
        assert!(project_security_status(fields).is_some());

        let placeholder = build_security_status(
            Utc::now(),
            &temp.path().join("missing-numbat"),
            &temp.path().join("missing-records"),
            "lease",
            None,
            None,
            &SecurityHealthEvidence::default(),
        );
        assert!(placeholder["active_bundle_digest"].is_null());
    }

    #[test]
    fn recent_tail_and_remote_evidence_distinguish_ok_failed_and_idle() {
        let temp = tempfile::tempdir().unwrap();
        let now = Utc::now();
        let timestamp = now.timestamp();
        let records = temp.path().join("records.ndjson");
        fs::write(&records, b"rejected line\n").unwrap();
        let status = |evidence: &SecurityHealthEvidence| {
            build_security_status(
                now,
                &temp.path().join("missing-numbat"),
                &records,
                "lease",
                None,
                Some(timestamp - 60),
                evidence,
            )
        };
        let green = status(&SecurityHealthEvidence {
            last_valid_record_at: Some(timestamp - 10),
            last_acked_at: Some(timestamp),
            ..Default::default()
        });
        assert_eq!(green["health"]["local_record"], "ok");
        assert_eq!(green["health"]["forwarder_ack"], "ok");

        let rejected = status(&SecurityHealthEvidence {
            last_rejected_record_at: Some(timestamp - 10),
            last_refusal_at: Some(timestamp),
            last_refusal_code: Some("SECURITY_V2_RECORD_CONFLICT".into()),
            ..Default::default()
        });
        assert_eq!(rejected["health"]["local_record"], "failed");
        assert_eq!(rejected["health"]["forwarder_ack"], "failed");

        let idle = status(&SecurityHealthEvidence {
            last_valid_record_at: Some(timestamp - 100),
            last_acked_at: Some(timestamp - 86_401),
            ..Default::default()
        });
        assert_eq!(idle["health"]["local_record"], "unavailable");
        assert_eq!(idle["health"]["forwarder_ack"], "unavailable");
        let stuck = status(&SecurityHealthEvidence {
            oldest_numbat_queued_at: Some(timestamp - 86_401),
            ..Default::default()
        });
        assert_eq!(stuck["health"]["forwarder_ack"], "failed");
    }

    #[test]
    fn forwarder_states_are_distinct_and_never_ok_with_undelivered_rows() {
        let now = Utc::now();
        let t = now.timestamp();
        let state = |evidence: SecurityHealthEvidence| forwarder_ack_state(now, &evidence);

        // Nothing forwarded yet, nothing waiting.
        assert_eq!(
            state(SecurityHealthEvidence::default()),
            ForwarderAckState::Idle
        );
        // Old acknowledgement, nothing waiting: idle again, not failed.
        let idle = state(SecurityHealthEvidence {
            last_acked_at: Some(t - 86_401),
            ..Default::default()
        });
        assert_eq!(idle, ForwarderAckState::Idle);
        assert_eq!(idle.wire_value(), "unavailable");

        let ok = state(SecurityHealthEvidence {
            last_acked_at: Some(t - 10),
            oldest_numbat_queued_at: Some(t - 5),
            ..Default::default()
        });
        assert_eq!(
            ok,
            ForwarderAckState::Ok,
            "an untried new row is not a backlog"
        );

        // The Nov 24 shape: four old parked rows, newer rows acknowledged.
        let backlog = state(SecurityHealthEvidence {
            last_acked_at: Some(t - 10),
            last_failure_at: Some(t - 3 * 86_400),
            oldest_numbat_queued_at: Some(t - 3 * 86_400),
            undelivered_numbat_rows: 4,
            parked_numbat_rows: 4,
            ..Default::default()
        });
        assert_eq!(backlog, ForwarderAckState::Backlog { rows: 4 });
        assert_eq!(backlog.as_str(), "backlog");
        assert_eq!(backlog.wire_value(), "failed");

        // A failed row waiting for its retry, even if young, is never ok.
        assert_eq!(
            state(SecurityHealthEvidence {
                last_acked_at: Some(t - 10),
                last_failure_at: Some(t - 20),
                oldest_numbat_queued_at: Some(t - 30),
                undelivered_numbat_rows: 1,
                ..Default::default()
            }),
            ForwarderAckState::Backlog { rows: 1 }
        );

        // Delivery failing now: a failure after the last acknowledgement.
        let failing = state(SecurityHealthEvidence {
            last_acked_at: Some(t - 100),
            last_failure_at: Some(t - 10),
            oldest_numbat_queued_at: Some(t - 200),
            undelivered_numbat_rows: 1,
            ..Default::default()
        });
        assert_eq!(failing, ForwarderAckState::Failed);
        // A credential failure releases rows without counting an attempt.
        assert_eq!(
            state(SecurityHealthEvidence {
                last_failure_at: Some(t - 10),
                oldest_numbat_queued_at: Some(t - 200),
                ..Default::default()
            }),
            ForwarderAckState::Failed
        );
        // A refusal after the last acknowledgement.
        assert_eq!(
            state(SecurityHealthEvidence {
                last_acked_at: Some(t - 100),
                last_refusal_at: Some(t - 10),
                last_refusal_code: Some("exhausted:SECURITY_V2_LEASE_REQUIRED".into()),
                ..Default::default()
            }),
            ForwarderAckState::Failed
        );
        // Old rows and no recent acknowledgement: not a backlog, a failure.
        assert_eq!(
            state(SecurityHealthEvidence {
                last_acked_at: Some(t - 2 * 86_400),
                oldest_numbat_queued_at: Some(t - 3 * 86_400),
                parked_numbat_rows: 4,
                undelivered_numbat_rows: 4,
                ..Default::default()
            }),
            ForwarderAckState::Failed
        );
    }
}
