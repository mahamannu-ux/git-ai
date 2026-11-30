// IT-T20f-02: one rule bundle and one activation lease signed by the live Google
// Cloud KMS `policy_bundle` and `activation_lease` keys (Task15n test keys), checked
// through the Endpoint's own `verify_trusted` with the stored platform root documents
// and the pinned root keyid. Public bytes only; see tests/fixtures/kms-live/README.md.
//
// The fixtures come from TrackAI `apps/api/src/features/security/task20-kms-fixtures.ts`.
// Until they are copied into tests/fixtures/kms-live, the test reads
// $TRACKAI_KMS_FIXTURES or ~/AIProjects/_bundles/kms-fixtures, and skips with a
// message when neither holds them.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use git_ai::trust::{
    ArtifactPurpose, DsseEnvelope, PLATFORM_SCOPE, TrustCode, TrustState, TrustStatus,
    VerifyTrustedInput, verify_trusted,
};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;

/// The Task15n live keys and offline root (Task15n handoff, gates 1 and 6): the
/// fixtures must come from exactly these, not from any self-consistent key set.
const ROOT_PIN: &str = "sha256:1a04c0b4ae4429fb81a2682653cba1b75d54f8628879360d5cd85ec57c7e105d";
const POLICY_BUNDLE_KEYID: &str =
    "sha256:ba2d7a652d95167b88706df1f1c2ffb79e9d8b28569fa7cf0c7348e6a0fb7cf6";
const ACTIVATION_LEASE_KEYID: &str =
    "sha256:798d56cf1082c59f43443e869afbeb63db848374ca84ce46d355949aa49e8f16";

struct Fixtures {
    dir: PathBuf,
    signed_at: String,
    pins: Vec<String>,
    roots: Vec<DsseEnvelope>,
}

fn fixture_dir() -> Option<PathBuf> {
    let candidates = [
        Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/kms-live")),
        std::env::var_os("TRACKAI_KMS_FIXTURES").map(PathBuf::from),
        std::env::var_os("HOME")
            .map(|home| PathBuf::from(home).join("AIProjects/_bundles/kms-fixtures")),
    ];
    candidates
        .into_iter()
        .flatten()
        .find(|dir| dir.join("bundle.dsse.json").is_file())
}

fn load() -> Option<Fixtures> {
    let Some(dir) = fixture_dir() else {
        // Set TRACKAI_REQUIRE_KMS_FIXTURES=1 where the fixtures must be present.
        assert!(
            std::env::var_os("TRACKAI_REQUIRE_KMS_FIXTURES").is_none(),
            "IT-T20f-02: live KMS fixtures are required but missing"
        );
        eprintln!(
            "IT-T20f-02 skipped: no live KMS fixtures (tests/fixtures/kms-live, \
             $TRACKAI_KMS_FIXTURES or ~/AIProjects/_bundles/kms-fixtures). \
             Generate them with TrackAI task20-kms-fixtures.ts."
        );
        return None;
    };
    let readme = fs::read_to_string(dir.join("README.md")).expect("README.md");
    let field = |name: &str| {
        readme
            .lines()
            .find_map(|line| line.strip_prefix(&format!("- {name}: ")))
            .unwrap_or_else(|| panic!("README.md has no `{name}` line"))
            .trim()
            .to_string()
    };
    let signed_at = field("signed_at");
    let pins = field("root pin(s)")
        .split(',')
        .map(|pin| pin.trim().to_string())
        .collect();
    let roots = serde_json::from_slice(&fs::read(dir.join("root-documents.json")).unwrap())
        .expect("root-documents.json");
    assert_eq!(pins, vec![ROOT_PIN.to_string()], "the Task15n root pin");
    for (name, key_file, keyid, label) in [
        (
            "bundle.dsse.json",
            "policy_bundle.spki.der",
            POLICY_BUNDLE_KEYID,
            "policy_bundle keyid",
        ),
        (
            "lease.dsse.json",
            "activation_lease.spki.der",
            ACTIVATION_LEASE_KEYID,
            "activation_lease keyid",
        ),
    ] {
        let envelope: DsseEnvelope =
            serde_json::from_slice(&fs::read(dir.join(name)).unwrap()).unwrap();
        assert_eq!(envelope.signatures.len(), 1, "{name}");
        assert_eq!(
            envelope.signatures[0].keyid, keyid,
            "{name}: signed by the Task15n KMS key"
        );
        assert_eq!(field(label), keyid, "{name}: README keyid");
        assert_eq!(
            git_ai::trust::documents::keyid_of(&fs::read(dir.join(key_file)).unwrap()),
            keyid,
            "{key_file}: SPKI hashes to the keyid"
        );
    }
    Some(Fixtures {
        dir,
        signed_at,
        pins,
        roots,
    })
}

fn envelope(fixtures: &Fixtures, name: &str) -> DsseEnvelope {
    serde_json::from_slice(&fs::read(fixtures.dir.join(name)).unwrap()).unwrap()
}

/// One minute after signing: inside the lease window and the key's validity, and
/// fixed, so the fixture never expires.
fn verify(fixtures: &Fixtures, envelope: &DsseEnvelope, purpose: ArtifactPurpose) -> TrustCode {
    let signed_at = chrono::DateTime::parse_from_rfc3339(&fixtures.signed_at).unwrap();
    let now = (signed_at + chrono::Duration::minutes(1))
        .with_timezone(&chrono::Utc)
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let verdict = verify_trusted(&VerifyTrustedInput {
        payload_type: envelope.payload_type.clone(),
        payload: STANDARD.decode(&envelope.payload).unwrap(),
        envelope: envelope.clone(),
        purpose,
        audience: PLATFORM_SCOPE.to_string(),
        signed_at: fixtures.signed_at.clone(),
        time_evidence: None,
        state: TrustState {
            pinned_root_keyids: fixtures.pins.clone(),
            pinned_root_threshold: None,
            root_documents: fixtures.roots.clone(),
            keyset_documents: BTreeMap::new(),
            customer_pins: None,
            last_trusted: BTreeMap::new(),
            now,
            trusted_time_floor: None,
            clock_skew_ms: None,
            production: true,
            allow_unpinned_root: None,
        },
    });
    assert_eq!(
        verdict.status == TrustStatus::Verified,
        verdict.code == TrustCode::Verified
    );
    verdict.code
}

fn with_signature(envelope: &DsseEnvelope, der: &[u8]) -> DsseEnvelope {
    let mut changed = envelope.clone();
    changed.signatures[0].sig = STANDARD.encode(der);
    changed
}

/// The same signature with S replaced by n - S (the other half of the curve order).
fn flipped_s(der: &[u8]) -> Vec<u8> {
    let signature = Signature::from_der(der).unwrap();
    let (r, s) = signature.split_scalars();
    Signature::from_scalars(r, -*s)
        .unwrap()
        .to_der()
        .as_bytes()
        .to_vec()
}

#[test]
fn it_t20f_02_live_kms_bundle_and_lease_verify_on_the_endpoint() {
    let Some(fixtures) = load() else {
        return;
    };
    let bundle = envelope(&fixtures, "bundle.dsse.json");
    let lease = envelope(&fixtures, "lease.dsse.json");
    assert_eq!(
        verify(&fixtures, &bundle, ArtifactPurpose::PolicyBundle),
        TrustCode::Verified
    );
    assert_eq!(
        verify(&fixtures, &lease, ArtifactPurpose::ActivationLease),
        TrustCode::Verified
    );

    // The lease names the bundle it activates.
    let lease_payload: serde_json::Value =
        serde_json::from_slice(&STANDARD.decode(&lease.payload).unwrap()).unwrap();
    let bundle_digest = format!(
        "{:x}",
        <sha2::Sha256 as sha2::Digest>::digest(STANDARD.decode(&bundle.payload).unwrap())
    );
    assert_eq!(
        lease_payload["bundle_digest"],
        serde_json::json!(bundle_digest)
    );

    // Each key signs only its own purpose.
    assert_ne!(
        verify(&fixtures, &bundle, ArtifactPurpose::ActivationLease),
        TrustCode::Verified
    );
    assert_ne!(
        verify(&fixtures, &lease, ArtifactPurpose::PolicyBundle),
        TrustCode::Verified
    );
}

#[test]
fn it_t20f_02_kms_der_signatures_verify_in_either_s_form() {
    let Some(fixtures) = load() else {
        return;
    };
    for (name, key_file, purpose) in [
        (
            "bundle.dsse.json",
            "policy_bundle.spki.der",
            ArtifactPurpose::PolicyBundle,
        ),
        (
            "lease.dsse.json",
            "activation_lease.spki.der",
            ArtifactPurpose::ActivationLease,
        ),
    ] {
        let envelope = envelope(&fixtures, name);
        let der = STANDARD.decode(&envelope.signatures[0].sig).unwrap();
        // KMS returns ASN.1 DER (SEQUENCE of two INTEGERs), never raw r||s.
        assert_eq!(der[0], 0x30, "{name}: KMS signature is DER");
        let signature = Signature::from_der(&der).unwrap();
        assert_eq!(
            signature.to_bytes().len(),
            64,
            "{name}: DER converts to raw r||s"
        );

        // The DER-to-raw signature verifies against the published SPKI key.
        let key =
            VerifyingKey::from_public_key_der(&fs::read(fixtures.dir.join(key_file)).unwrap())
                .unwrap();
        let signed = git_ai::trust::dsse::pae(
            &envelope.payload_type,
            &STANDARD.decode(&envelope.payload).unwrap(),
        );
        assert!(
            key.verify(&signed, &signature).is_ok(),
            "{name}: raw signature verifies"
        );

        // KMS does not normalize S. Both forms of the same signature are accepted,
        // so a high-S KMS signature never fails the Endpoint check.
        let other = flipped_s(&der);
        assert_ne!(other, der);
        assert_eq!(
            verify(&fixtures, &with_signature(&envelope, &other), purpose),
            TrustCode::Verified,
            "{name}: the other S form verifies"
        );
        let low = signature.normalize_s().unwrap_or(signature);
        assert_eq!(
            verify(
                &fixtures,
                &with_signature(&envelope, low.to_der().as_bytes()),
                purpose
            ),
            TrustCode::Verified,
            "{name}: the low-S form verifies"
        );

        // A changed payload byte still fails.
        let mut tampered = envelope.clone();
        let mut payload = STANDARD.decode(&tampered.payload).unwrap();
        payload[0] ^= 1;
        tampered.payload = STANDARD.encode(payload);
        assert_ne!(verify(&fixtures, &tampered, purpose), TrustCode::Verified);
    }
}
