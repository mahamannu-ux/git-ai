//! Task9f4a: signed fleet transport using Task15's existing trust verifier.
//! The frozen fleet body is unchanged; all execution retains the complete DSSE.

use super::{
    ConfigurationEnvelope, ConfigurationVerifier, VerificationMetadata, VerificationResult,
};
use crate::security::lease_state::{DurableSecurityState, LeaseStateStore};
use crate::security::policy_apply::{FileTrustVerifier, PolicyTrustVerifier, PolicyVerifyInput};
use crate::trust::{ArtifactPurpose, DsseEnvelope, TrustStatus, TrustVerdict, TrustedDocumentRef};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

pub const FLEET_PAYLOAD_TYPE: &str = "application/vnd.trackai.fleet-configuration+json";
pub const RELEASE_PAYLOAD_TYPE: &str = "application/vnd.trackai.release-manifest+json";
pub const MAX_SIGNED_CONFIGURATION_BYTES: usize = 512 * 1024;
const MAX_AUTHORIZATION_SECONDS: i64 = 3600;
static TRUST_PROGRESS_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone)]
pub struct ExpectedFleetIdentity {
    pub tenant_id: String,
    pub machine_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedAuthorization {
    schema_version: String,
    tenant_id: String,
    machine_id: String,
    pub issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    pub configuration: ConfigurationEnvelope,
    release: Option<DsseEnvelope>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedRelease {
    schema_version: String,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    version: String,
    release_tag: String,
    manifest_url: String,
    manifest_sha256: String,
}

fn payload(envelope: &DsseEnvelope, kind: &str) -> Result<Vec<u8>, ()> {
    if envelope.payload_type != kind
        || envelope.has_unknown_fields()
        || envelope.signatures.len() != 1
        || envelope.signatures[0].has_unknown_fields()
    {
        return Err(());
    }
    let bytes = crate::trust::documents::decode_base64_strict(
        &envelope.payload,
        MAX_SIGNED_CONFIGURATION_BYTES,
    )
    .ok_or(())?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
    let canonical = serde_json_canonicalizer::to_vec(&value).map_err(|_| ())?;
    if canonical != bytes {
        return Err(());
    }
    Ok(bytes)
}

type DecodedAuthorization = (DsseEnvelope, SignedAuthorization, Vec<u8>);

pub(crate) fn decode(raw: &[u8]) -> Result<Option<DecodedAuthorization>, ()> {
    if raw.len() > MAX_SIGNED_CONFIGURATION_BYTES {
        return Err(());
    }
    let value: serde_json::Value = serde_json::from_slice(raw).map_err(|_| ())?;
    if value.get("payloadType").is_none() {
        return Ok(None);
    }
    let envelope: DsseEnvelope = serde_json::from_value(value).map_err(|_| ())?;
    let bytes = payload(&envelope, FLEET_PAYLOAD_TYPE)?;
    let authorization: SignedAuthorization = serde_json::from_slice(&bytes).map_err(|_| ())?;
    if authorization.schema_version != "trackai.fleet-configuration/1" {
        return Err(());
    }
    Ok(Some((envelope, authorization, bytes)))
}

pub(crate) fn configuration_bytes(raw: &[u8]) -> Result<Vec<u8>, ()> {
    let bytes = match decode(raw)? {
        Some((_, auth, _)) => {
            serde_json_canonicalizer::to_vec(&auth.configuration).map_err(|_| ())?
        }
        None => raw.to_vec(),
    };
    if bytes.len() > super::MAX_CONFIGURATION_BYTES {
        return Err(());
    }
    Ok(bytes)
}

pub(crate) fn is_signed(raw: &[u8]) -> bool {
    matches!(decode(raw), Ok(Some(_)))
}

pub(crate) fn refresh_is_compatible(
    candidate: &super::VerifiedConfiguration,
    active: &super::VerifiedConfiguration,
) -> bool {
    let (Some(candidate_raw), Some(active_raw)) = (
        candidate.exact_json.as_deref(),
        active.exact_json.as_deref(),
    ) else {
        return false;
    };
    let Ok(Some((_, new, _))) = decode(candidate_raw.as_bytes()) else {
        return false;
    };
    let previous_time = decode(active_raw.as_bytes())
        .ok()
        .flatten()
        .map(|(_, a, _)| a.issued_at);
    if previous_time.is_some_and(|time| new.issued_at < time) {
        return false;
    }
    let stable = |config: &ConfigurationEnvelope| {
        let mut value = serde_json::to_value(config).ok()?;
        // v3's lease reference renews independently of the immutable assignment.
        value.as_object_mut()?.remove("securityLease");
        Some(value)
    };
    stable(&candidate.envelope).is_some_and(|value| Some(value) == stable(&active.envelope))
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustProgress {
    #[serde(default)]
    last_trusted: BTreeMap<String, TrustedDocumentRef>,
    trusted_time_floor: Option<String>,
}

pub struct Task15ConfigurationVerifier {
    identity: ExpectedFleetIdentity,
    now: DateTime<Utc>,
    trust: Box<dyn PolicyTrustVerifier>,
    security: DurableSecurityState,
    progress_path: PathBuf,
}

impl Task15ConfigurationVerifier {
    pub fn new(
        identity: ExpectedFleetIdentity,
        now: DateTime<Utc>,
        trust: Box<dyn PolicyTrustVerifier>,
        security: DurableSecurityState,
        progress_path: PathBuf,
    ) -> Self {
        Self {
            identity,
            now,
            trust,
            security,
            progress_path,
        }
    }

    fn context(&self) -> Result<DurableSecurityState, VerificationResult> {
        let progress = match fs::read(&self.progress_path) {
            Ok(bytes) if bytes.len() <= super::MAX_CONFIGURATION_BYTES => {
                serde_json::from_slice::<TrustProgress>(&bytes)
                    .map_err(|_| VerificationResult::Unavailable)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => TrustProgress::default(),
            _ => return Err(VerificationResult::Unavailable),
        };
        let mut state = self.security.clone();
        for (scope, next) in progress.last_trusted {
            if let Some(existing) = state.last_trusted.get(&scope) {
                if existing.version == next.version && existing.digest != next.digest {
                    return Err(VerificationResult::Rejected);
                }
                if existing.version > next.version {
                    continue;
                }
            }
            state.last_trusted.insert(scope, next);
        }
        let security_floor = state.trusted_time_floor.clone();
        for floor in [security_floor, progress.trusted_time_floor]
            .into_iter()
            .flatten()
        {
            let time = floor
                .parse::<DateTime<Utc>>()
                .map_err(|_| VerificationResult::Unavailable)?;
            let existing = state
                .trusted_time_floor
                .as_ref()
                .and_then(|s| s.parse::<DateTime<Utc>>().ok());
            if existing.is_none_or(|t| time > t) {
                state.trusted_time_floor = Some(floor.clone());
            }
        }
        Ok(state)
    }

    fn accept_trust(
        &self,
        state: &mut DurableSecurityState,
        verdict: TrustVerdict,
    ) -> Result<(), VerificationResult> {
        match verdict.status {
            TrustStatus::Rejected => return Err(VerificationResult::Rejected),
            TrustStatus::Unavailable => return Err(VerificationResult::Unavailable),
            TrustStatus::Verified => {}
        }
        if let Some(trusted) = verdict.trusted {
            state.last_trusted.extend(trusted);
        }
        if let Some(time) = verdict.trusted_time {
            state.trusted_time_floor = Some(time);
        }
        // A verified release proof also establishes root/time floors even if the
        // accompanying fleet key is revoked. Never roll those trust facts back.
        super::atomic_write_json(
            &self.progress_path,
            &TrustProgress {
                last_trusted: state.last_trusted.clone(),
                trusted_time_floor: state.trusted_time_floor.clone(),
            },
        )
        .map_err(|_| VerificationResult::Unavailable)
    }

    fn verify_inner(&self, raw: &[u8]) -> Result<(), VerificationResult> {
        let Some((envelope, auth, signed_bytes)) =
            decode(raw).map_err(|_| VerificationResult::Rejected)?
        else {
            return Err(VerificationResult::Unavailable);
        };
        if !super::valid_uuid(&self.identity.tenant_id)
            || !super::valid_uuid(&self.identity.machine_id)
            || auth.tenant_id != self.identity.tenant_id
            || auth.machine_id != self.identity.machine_id
            || auth.issued_at > self.now + chrono::Duration::minutes(5)
            || auth.expires_at <= self.now
            || auth.expires_at <= auth.issued_at
            || auth.expires_at
                > auth.issued_at + chrono::Duration::seconds(MAX_AUTHORIZATION_SECONDS)
        {
            return Err(VerificationResult::Rejected);
        }
        if auth.configuration.valid_until().is_some_and(|s| {
            s.parse::<DateTime<Utc>>()
                .map_or(true, |t| auth.expires_at > t)
        }) {
            return Err(VerificationResult::Rejected);
        }
        if auth.configuration.security_lease().is_some_and(|l| {
            l.expires_at
                .parse::<DateTime<Utc>>()
                .map_or(true, |t| auth.expires_at > t)
        }) {
            return Err(VerificationResult::Rejected);
        }
        let mut state = self.context()?;
        if let Some(desired) = auth.configuration.desired_release() {
            let release = auth.release.as_ref().ok_or(VerificationResult::Rejected)?;
            let bytes =
                payload(release, RELEASE_PAYLOAD_TYPE).map_err(|_| VerificationResult::Rejected)?;
            let body: SignedRelease =
                serde_json::from_slice(&bytes).map_err(|_| VerificationResult::Rejected)?;
            if body.schema_version != "trackai.release-manifest/1"
                || body.issued_at > self.now + chrono::Duration::minutes(5)
                || body.expires_at <= self.now
                || body.expires_at <= body.issued_at
                || body.expires_at > body.issued_at + chrono::Duration::days(30)
                || body.expires_at < auth.expires_at
                || body.version != desired.version
                || body.release_tag != desired.release_tag
                || body.manifest_url != desired.manifest_url
                || body.manifest_sha256 != desired.manifest_sha256
            {
                return Err(VerificationResult::Rejected);
            }
            let verdict = self.trust.verify(PolicyVerifyInput {
                envelope: release,
                payload: &bytes,
                payload_type: RELEASE_PAYLOAD_TYPE,
                purpose: ArtifactPurpose::Release,
                signed_at: &body
                    .issued_at
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                now: self.now,
                persisted: &state,
            });
            self.accept_trust(&mut state, verdict)?;
        } else if auth.release.is_some() {
            return Err(VerificationResult::Rejected);
        }
        let verdict = self.trust.verify(PolicyVerifyInput {
            envelope: &envelope,
            payload: &signed_bytes,
            payload_type: FLEET_PAYLOAD_TYPE,
            purpose: ArtifactPurpose::FleetConfig,
            signed_at: &auth
                .issued_at
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            now: self.now,
            persisted: &state,
        });
        self.accept_trust(&mut state, verdict)
    }
}

impl ConfigurationVerifier for Task15ConfigurationVerifier {
    fn verify(&self, raw: &[u8], _: &VerificationMetadata) -> VerificationResult {
        let Ok(_guard) = TRUST_PROGRESS_LOCK.lock() else {
            return VerificationResult::Unavailable;
        };
        match self.verify_inner(raw) {
            Ok(()) => VerificationResult::Verified,
            Err(result) => result,
        }
    }
}

/// Missing non-secret machine binding never trusts an identity from the response.
pub fn verifier_for_bootstrap(
    bootstrap: &crate::metrics::delivery::DeliveryPolicyCache,
    now: DateTime<Utc>,
) -> Box<dyn ConfigurationVerifier> {
    let Some(machine_id) = bootstrap.fleet_machine_id() else {
        return Box::new(super::UnavailableVerifier);
    };
    let bindings = bootstrap.health_bindings();
    let [binding] = bindings.as_slice() else {
        return Box::new(super::UnavailableVerifier);
    };
    let Some(home) = dirs::home_dir() else {
        return Box::new(super::UnavailableVerifier);
    };
    let security_dir = home.join(".git-ai/internal/security");
    Box::new(Task15ConfigurationVerifier::new(
        ExpectedFleetIdentity {
            tenant_id: binding.tenant_id.clone(),
            machine_id: machine_id.into(),
        },
        now,
        Box::new(FileTrustVerifier::new(security_dir.clone())),
        LeaseStateStore::load(&security_dir).snapshot(),
        home.join(".git-ai/fleet/trust-state.json"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fleet::{
        AcknowledgementResult, BootstrapRepositories, authorize_desired_release,
        process_configuration,
    };
    use crate::security::lease_state::DurableSecurityState;
    use crate::security::policy_apply::FileTrustVerifier;
    use serde_json::{Value, json};
    use tempfile::TempDir;

    struct EmptyBootstrap;
    impl BootstrapRepositories for EmptyBootstrap {
        fn contains_repository_id(&self, _: &str) -> bool {
            false
        }
        fn repository_count(&self) -> usize {
            0
        }
    }
    fn vector() -> Value {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/task9f4a/signed-configuration.json"
        ))
        .unwrap()
    }
    fn verifier(
        dir: &TempDir,
        v: &Value,
        machine: &str,
        now: DateTime<Utc>,
    ) -> Task15ConfigurationVerifier {
        let security = dir.path().join("security");
        std::fs::create_dir_all(security.join("trust")).unwrap();
        std::fs::write(
            security.join("trust/root.json"),
            serde_json::to_vec(&v["roots"]).unwrap(),
        )
        .unwrap();
        std::fs::write(
            security.join("dev-pins.json"),
            serde_json::to_vec(&json!([v["root_pin"]])).unwrap(),
        )
        .unwrap();
        Task15ConfigurationVerifier::new(
            ExpectedFleetIdentity {
                tenant_id: v["identity"]["tenantId"].as_str().unwrap().into(),
                machine_id: machine.into(),
            },
            now,
            Box::new(FileTrustVerifier::new(security)),
            DurableSecurityState::default(),
            dir.path().join("fleet/trust-state.json"),
        )
    }
    fn bytes(v: &Value, key: &str) -> Vec<u8> {
        serde_json::to_vec(&v[key]).unwrap()
    }
    #[test]
    fn signed_transport_real_signatures_survive_restart_and_reject_replay() {
        let v = vector();
        let dir = TempDir::new().unwrap();
        let now = v["now"].as_str().unwrap().parse::<DateTime<Utc>>().unwrap();
        let machine = v["identity"]["machineId"].as_str().unwrap();
        let verify = verifier(&dir, &v, machine, now);
        let path = dir.path().join("fleet/state.json");
        assert_eq!(
            process_configuration(
                &bytes(&v, "good"),
                now,
                "1.6.19",
                &EmptyBootstrap,
                &verify,
                &path
            )
            .result,
            AcknowledgementResult::Applied
        );
        let fresh = verifier(&dir, &v, machine, now);
        assert!(
            authorize_desired_release(
                &path,
                "44444444-4444-4444-8444-444444444444",
                7,
                now,
                "1.6.19",
                &EmptyBootstrap,
                &fresh
            )
            .is_ok()
        );
        assert_eq!(
            process_configuration(
                &bytes(&v, "next"),
                now,
                "1.6.19",
                &EmptyBootstrap,
                &fresh,
                &path
            )
            .result,
            AcknowledgementResult::Applied
        );
        let retained = std::fs::read(&path).unwrap();
        assert_eq!(
            process_configuration(
                &bytes(&v, "good"),
                now,
                "1.6.19",
                &EmptyBootstrap,
                &fresh,
                &path
            )
            .result,
            AcknowledgementResult::RejectedInvalid
        );
        assert_eq!(std::fs::read(&path).unwrap(), retained);
        assert_eq!(
            process_configuration(
                &bytes(&v, "rollback"),
                now,
                "1.6.19",
                &EmptyBootstrap,
                &fresh,
                &path
            )
            .result,
            AcknowledgementResult::Applied
        );
    }
    #[test]
    fn signed_transport_machine_purpose_expiry_and_tamper_keep_last_known_good() {
        let v = vector();
        let dir = TempDir::new().unwrap();
        let now = v["now"].as_str().unwrap().parse::<DateTime<Utc>>().unwrap();
        let machine = v["identity"]["machineId"].as_str().unwrap();
        let verify = verifier(&dir, &v, machine, now);
        let path = dir.path().join("fleet/state.json");
        assert_eq!(
            process_configuration(
                &bytes(&v, "good"),
                now,
                "1.6.19",
                &EmptyBootstrap,
                &verify,
                &path
            )
            .result,
            AcknowledgementResult::Applied
        );
        let retained = std::fs::read(&path).unwrap();
        let wrong = verifier(&dir, &v, "99999999-9999-4999-8999-999999999999", now);
        assert_ne!(
            process_configuration(
                &bytes(&v, "good"),
                now,
                "1.6.19",
                &EmptyBootstrap,
                &wrong,
                &path
            )
            .result,
            AcknowledgementResult::Applied
        );
        assert_ne!(
            process_configuration(
                &bytes(&v, "wrong_purpose"),
                now,
                "1.6.19",
                &EmptyBootstrap,
                &verify,
                &path
            )
            .result,
            AcknowledgementResult::Applied
        );
        let late = now + chrono::Duration::hours(2);
        let expired = verifier(&dir, &v, machine, late);
        assert_ne!(
            process_configuration(
                &bytes(&v, "good"),
                late,
                "1.6.19",
                &EmptyBootstrap,
                &expired,
                &path
            )
            .result,
            AcknowledgementResult::Applied
        );
        for name in ["wrong_release", "same_epoch_changed"] {
            assert_ne!(
                process_configuration(
                    &bytes(&v, name),
                    now,
                    "1.6.19",
                    &EmptyBootstrap,
                    &verify,
                    &path
                )
                .result,
                AcknowledgementResult::Applied
            );
        }
        let mut tenant = verifier(&dir, &v, machine, now);
        tenant.identity.tenant_id = "99999999-9999-4999-8999-999999999999".into();
        assert_ne!(
            process_configuration(
                &bytes(&v, "good"),
                now,
                "1.6.19",
                &EmptyBootstrap,
                &tenant,
                &path
            )
            .result,
            AcknowledgementResult::Applied
        );
        let mut tampered = v["good"].clone();
        tampered["signatures"][0]["sig"] = json!("AAAA");
        assert_ne!(
            process_configuration(
                &serde_json::to_vec(&tampered).unwrap(),
                now,
                "1.6.19",
                &EmptyBootstrap,
                &verify,
                &path
            )
            .result,
            AcknowledgementResult::Applied
        );
        assert_eq!(std::fs::read(&path).unwrap(), retained);
    }
    #[test]
    fn signed_transport_refresh_is_idempotent_but_revoked_root_cannot_be_rolled_back() {
        let v = vector();
        let dir = TempDir::new().unwrap();
        let now = v["now"].as_str().unwrap().parse::<DateTime<Utc>>().unwrap();
        let machine = v["identity"]["machineId"].as_str().unwrap();
        let verify = verifier(&dir, &v, machine, now);
        let path = dir.path().join("fleet/state.json");
        assert_eq!(
            process_configuration(
                &bytes(&v, "good"),
                now,
                "1.6.19",
                &EmptyBootstrap,
                &verify,
                &path
            )
            .result,
            AcknowledgementResult::Applied
        );
        assert_eq!(
            process_configuration(
                &bytes(&v, "refreshed"),
                now,
                "1.6.19",
                &EmptyBootstrap,
                &verify,
                &path
            )
            .result,
            AcknowledgementResult::Applied
        );
        std::fs::write(
            dir.path().join("security/trust/root.json"),
            serde_json::to_vec(&v["revoked_roots"]).unwrap(),
        )
        .unwrap();
        assert!(
            authorize_desired_release(
                &path,
                "44444444-4444-4444-8444-444444444444",
                7,
                now,
                "1.6.19",
                &EmptyBootstrap,
                &verify
            )
            .is_err()
        );
    }
    #[test]
    fn signed_transport_revocation_prevents_download_and_old_root_restore() {
        use crate::fleet::managed_update::{
            BundleFetch, ManagedUpdateError, StageOutcome, stage_retained_release,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct NeverFetch(AtomicUsize);
        impl BundleFetch for NeverFetch {
            fn fetch_bytes(&self, _: &str) -> Result<Vec<u8>, ManagedUpdateError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(ManagedUpdateError::DownloadFailed)
            }
        }
        let v = vector();
        let dir = TempDir::new().unwrap();
        let now = v["now"].as_str().unwrap().parse::<DateTime<Utc>>().unwrap();
        let machine = v["identity"]["machineId"].as_str().unwrap();
        let verify = verifier(&dir, &v, machine, now);
        let path = dir.path().join("fleet/state.json");
        assert_eq!(
            process_configuration(
                &bytes(&v, "good"),
                now,
                "1.6.19",
                &EmptyBootstrap,
                &verify,
                &path
            )
            .result,
            AcknowledgementResult::Applied
        );
        let retained = std::fs::read(&path).unwrap();
        let root = dir.path().join("security/trust/root.json");
        std::fs::write(&root, serde_json::to_vec(&v["revoked_roots"]).unwrap()).unwrap();
        let fetch = NeverFetch(AtomicUsize::new(0));
        let staging = dir.path().join("staging");
        assert!(matches!(
            stage_retained_release(
                &path,
                now,
                "1.6.19",
                &EmptyBootstrap,
                &verify,
                "1.6.19",
                &fetch,
                &staging
            )
            .unwrap(),
            StageOutcome::SkippedNotAuthorized { .. }
        ));
        assert_eq!(fetch.0.load(Ordering::SeqCst), 0);
        assert!(!staging.exists());
        std::fs::write(&root, serde_json::to_vec(&v["roots"]).unwrap()).unwrap();
        assert!(
            authorize_desired_release(
                &path,
                "44444444-4444-4444-8444-444444444444",
                7,
                now,
                "1.6.19",
                &EmptyBootstrap,
                &verify
            )
            .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), retained);
    }

    #[test]
    fn signed_bootstrap_machine_id_is_optional_for_delivery_but_required_for_fleet_trust() {
        use crate::metrics::delivery::DeliveryPolicyCache;
        let legacy = DeliveryPolicyCache::from_json(r#"{"version":1,"repositories":[]}"#).unwrap();
        assert_eq!(legacy.fleet_machine_id(), None);
        let now = Utc::now();
        assert_eq!(
            verifier_for_bootstrap(&legacy, now).verify(
                b"{}",
                &VerificationMetadata {
                    required: true,
                    state: super::super::VerificationState::Unavailable
                }
            ),
            VerificationResult::Unavailable
        );
        assert!(
            DeliveryPolicyCache::from_json(
                r#"{"version":1,"machine_id":"invalid","repositories":[]}"#
            )
            .is_err()
        );
        let configured=DeliveryPolicyCache::from_json(r#"{"version":1,"machine_id":"33333333-3333-4333-8333-333333333333","repositories":[]}"#).unwrap();
        assert_eq!(
            configured.fleet_machine_id(),
            Some("33333333-3333-4333-8333-333333333333")
        );
    }
    #[test]
    fn signed_v3_lease_reference_renews_without_reassigning_or_allowing_old_proof_replay() {
        let v = vector();
        let dir = TempDir::new().unwrap();
        let now = v["now"].as_str().unwrap().parse::<DateTime<Utc>>().unwrap();
        let machine = v["identity"]["machineId"].as_str().unwrap();
        let verify = verifier(&dir, &v, machine, now);
        let path = dir.path().join("fleet/state.json");
        assert_eq!(
            process_configuration(
                &bytes(&v, "v3"),
                now,
                "1.6.19",
                &EmptyBootstrap,
                &verify,
                &path
            )
            .result,
            AcknowledgementResult::Applied
        );
        assert_eq!(
            process_configuration(
                &bytes(&v, "v3_refreshed"),
                now,
                "1.6.19",
                &EmptyBootstrap,
                &verify,
                &path
            )
            .result,
            AcknowledgementResult::Applied
        );
        let state = crate::fleet::load_state(&path).unwrap();
        assert!(state.previous.is_none());
        assert_eq!(
            state
                .active
                .unwrap()
                .envelope
                .security_lease()
                .unwrap()
                .lease_id,
            "88888888-8888-4888-8888-888888888888"
        );
        let saved = std::fs::read(&path).unwrap();
        assert_eq!(
            process_configuration(
                &bytes(&v, "v3"),
                now,
                "1.6.19",
                &EmptyBootstrap,
                &verify,
                &path
            )
            .result,
            AcknowledgementResult::RejectedInvalid
        );
        assert_eq!(std::fs::read(&path).unwrap(), saved);
    }
}
