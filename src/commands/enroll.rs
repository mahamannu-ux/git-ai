//! TrackAI device enrollment. Wire contract: TrackAI b2cdf68, enrollment-v1 and
//! delivery-policy-v1. Secret-bearing bodies never implement Debug or reach logs.
use crate::auth::machine_credentials::{
    MachineCredential, MachineCredentialStore, default_machine_credential_store,
};
use crate::commands::fleet::{default_policy_path, install_credential, write_validated_bootstrap};
use crate::fleet::atomic_write_json;
use crate::utils::LockFile;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const LIMIT: u64 = 256 * 1024;
const STORE_FAILURE: &str = "the credential could not be stored: revoke this machine in My machines, then run git-ai enroll again";

pub fn handle_enroll(args: &[String]) {
    if args == ["--help"] || args == ["-h"] {
        println!(
            "git-ai enroll --server <https url> [--name <display name>] [--no-browser] [--replace]"
        );
        return;
    }
    let result = (|| {
        let options = Options::parse(args)?;
        let path = default_policy_path().ok_or("home_unavailable")?;
        let mut transport = HttpTransport::new(&options.server);
        enroll(
            &options,
            &path,
            default_machine_credential_store().as_ref(),
            &mut transport,
            &mut RealWait(Instant::now()),
            &mut std::io::stdout().lock(),
        )
    })();
    if let Err(code) = result {
        eprintln!("enroll=stopped reason={code}");
        std::process::exit(1);
    }
}

struct Options {
    server: String,
    name: String,
    no_browser: bool,
    replace: bool,
}
impl Options {
    fn parse(args: &[String]) -> Result<Self, &'static str> {
        let mut server = None;
        let mut name = "TrackAI Endpoint".to_string();
        let mut no_browser = false;
        let mut replace = false;
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--server" if server.is_none() => {
                    server = Some(normalize_server(args.next().ok_or("usage")?)?)
                }
                "--name" => name = args.next().ok_or("usage")?.clone(),
                "--no-browser" => no_browser = true,
                "--replace" => replace = true,
                _ => return Err("usage"),
            }
        }
        if name.is_empty() || name.len() > 128 || !name.bytes().all(|b| (32..=126).contains(&b)) {
            return Err("invalid_name");
        }
        Ok(Self {
            server: server.ok_or("usage")?,
            name,
            no_browser,
            replace,
        })
    }
}
fn normalize_server(raw: &str) -> Result<String, &'static str> {
    let url = url::Url::parse(raw).map_err(|_| "invalid_server")?;
    if raw.len() > 2048
        || !crate::commands::fleet::secure_api_base(raw)
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || raw.chars().any(char::is_control)
    {
        return Err("invalid_server");
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}
fn valid_uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StartResponse {
    device_code: String,
    user_code: String,
    verification_uri: String,
    expires_in: u64,
    interval: u64,
}
impl Drop for StartResponse {
    fn drop(&mut self) {
        self.device_code.zeroize();
    }
}
impl StartResponse {
    fn approval_url(&self) -> Result<String, &'static str> {
        if self.device_code.len() != 43
            || !self
                .device_code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || self.user_code.len() != 9
            || self.user_code.as_bytes()[4] != b'-'
            || !self
                .user_code
                .bytes()
                .enumerate()
                .all(|(i, b)| i == 4 || b"BCDFGHJKLMNPQRSTVWXZ".contains(&b))
            || self.expires_in != 600
            || self.interval != 5
        {
            return Err("invalid_start_response");
        }
        let mut url = url::Url::parse(&normalize_server(&self.verification_uri)?)
            .map_err(|_| "invalid_start_response")?;
        if self.verification_uri.contains(&self.device_code) {
            return Err("invalid_start_response");
        }
        url.query_pairs_mut().append_pair("code", &self.user_code);
        Ok(url.to_string())
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Collected {
    machine_id: String,
    credential: String,
    tenant_domain: String,
}
impl Drop for Collected {
    fn drop(&mut self) {
        self.credential.zeroize();
    }
}
impl Collected {
    fn validate(&self) -> Result<(), &'static str> {
        if !valid_uuid(&self.machine_id)
            || self.tenant_domain.is_empty()
            || self.tenant_domain.len() > 253
            || !self
                .tenant_domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err("invalid_approval_response");
        }
        Ok(())
    }
}
struct Reply {
    status: u16,
    body: Zeroizing<Vec<u8>>,
    retry_after: Option<u64>,
}
trait Transport {
    fn server(&self) -> &str;
    fn request(
        &mut self,
        path: &str,
        body: Option<&[u8]>,
        credential: Option<&MachineCredential>,
    ) -> Result<Reply, &'static str>;
}
struct HttpTransport {
    server: String,
    agent: ureq::Agent,
}
impl HttpTransport {
    fn new(server: &str) -> Self {
        Self {
            server: server.into(),
            agent: crate::http::build_agent(Some(10)),
        }
    }
}
impl Transport for HttpTransport {
    fn server(&self) -> &str {
        &self.server
    }
    fn request(
        &mut self,
        path: &str,
        body: Option<&[u8]>,
        credential: Option<&MachineCredential>,
    ) -> Result<Reply, &'static str> {
        let url = format!("{}{path}", self.server);
        // Never follow redirects carrying a device code or machine credential.
        let mut response = if let Some(body) = body {
            self.agent
                .post(&url)
                .config()
                .max_redirects(0)
                .build()
                .header("Content-Type", "application/json")
                .send(body)
        } else {
            self.agent
                .get(&url)
                .config()
                .max_redirects(0)
                .build()
                .header(
                    "X-API-Key",
                    credential_header(credential.ok_or("credential_unavailable")?)?,
                )
                .call()
        }
        .map_err(|_| "network_unavailable")?;
        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get("Retry-After")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let mut body = Zeroizing::new(Vec::new());
        response
            .body_mut()
            .as_reader()
            .take(LIMIT + 1)
            .read_to_end(&mut body)
            .map_err(|_| "response_unavailable")?;
        if body.len() as u64 > LIMIT {
            return Err("response_too_large");
        }
        Ok(Reply {
            status,
            body,
            retry_after,
        })
    }
}
fn credential_header(
    credential: &MachineCredential,
) -> Result<ureq::http::HeaderValue, &'static str> {
    let mut header = ureq::http::HeaderValue::from_str(credential.expose())
        .map_err(|_| "credential_unavailable")?;
    header.set_sensitive(true);
    Ok(header)
}

trait Wait {
    fn elapsed(&self) -> Duration;
    fn sleep(&mut self, duration: Duration);
}
struct RealWait(Instant);
impl Wait for RealWait {
    fn elapsed(&self) -> Duration {
        self.0.elapsed()
    }
    fn sleep(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
}
fn collect(
    transport: &mut dyn Transport,
    start: &StartResponse,
    wait: &mut dyn Wait,
) -> Result<Collected, &'static str> {
    let began = Duration::ZERO;
    let mut interval = 5u64;
    let mut delay = interval;
    #[derive(Serialize)]
    struct PollRequest<'a> {
        device_code: &'a str,
    }
    let body = Zeroizing::new(
        serde_json::to_vec(&PollRequest {
            device_code: &start.device_code,
        })
        .map_err(|_| "invalid_start_response")?,
    );
    loop {
        let remaining =
            Duration::from_secs(600).saturating_sub(wait.elapsed().saturating_sub(began));
        if Duration::from_secs(delay) >= remaining {
            return Err("timed_out");
        }
        wait.sleep(Duration::from_secs(delay));
        delay = interval;
        match transport.request("/enrollment/poll", Some(&body), None) {
            Err(_) => continue,
            Ok(reply) => {
                if wait.elapsed().saturating_sub(began) >= Duration::from_secs(600) {
                    return Err("timed_out");
                }
                match reply.status {
                    200 => {
                        let collected: Collected = serde_json::from_slice(&reply.body)
                            .map_err(|_| "invalid_approval_response")?;
                        collected.validate()?;
                        return Ok(collected);
                    }
                    429 | 503 => delay = interval.max(reply.retry_after.unwrap_or(interval)),
                    400 => {
                        #[derive(Deserialize)]
                        struct PollError {
                            error: String,
                        }
                        let error: PollError =
                            serde_json::from_slice(&reply.body).map_err(|_| "poll_refused")?;
                        match error.error.as_str() {
                            "authorization_pending" => {}
                            "slow_down" => {
                                interval = interval.saturating_add(5);
                                delay = interval;
                            }
                            "expired_token" => return Err("expired_token"),
                            "access_denied" => return Err("access_denied"),
                            _ => return Err("poll_refused"),
                        }
                    }
                    _ => return Err("poll_refused"),
                }
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyResponse {
    version: u8,
    tenant_id: String,
    machine_id: String,
    repositories: Vec<Repository>,
    refresh_after_seconds: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Repository {
    repository_id: String,
    repository_url: String,
}
impl PolicyResponse {
    fn parse(raw: &[u8]) -> Result<Self, &'static str> {
        let policy: Self = serde_json::from_slice(raw).map_err(|_| "invalid_delivery_policy")?;
        if policy.version != 1
            || !valid_uuid(&policy.tenant_id)
            || !valid_uuid(&policy.machine_id)
            || policy.repositories.len() > 500
        {
            return Err("invalid_delivery_policy");
        }
        let mut urls = std::collections::HashSet::new();
        let mut previous: Option<&str> = None;
        for repo in &policy.repositories {
            if !valid_uuid(&repo.repository_id)
                || previous.is_some_and(|prev| prev >= repo.repository_id.as_str())
                || crate::repo_url::normalize_repo_url(&repo.repository_url)
                    .ok()
                    .as_ref()
                    != Some(&repo.repository_url)
                || !urls.insert(&repo.repository_url)
            {
                return Err("invalid_delivery_policy");
            }
            previous = Some(&repo.repository_id);
        }
        Ok(policy)
    }
    fn bootstrap(&self, server: &str, key_id: &str) -> Result<Value, &'static str> {
        let server = normalize_server(server)?;
        Ok(
            json!({"version":1, "machine_id":self.machine_id, "repositories":self.repositories.iter().map(|repo| json!({
            "repository_id":repo.repository_id,"repository_url":repo.repository_url,"tenant_id":self.tenant_id,
            "api_base_url":server,"credential_key_id":key_id
        })).collect::<Vec<_>>()}),
        )
    }
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}
fn installation_path(path: &Path) -> PathBuf {
    path.parent()
        .unwrap_or(Path::new("."))
        .join("enrollment-installation-id.json")
}
pub(crate) fn policy_lock(path: &Path) -> Result<LockFile, &'static str> {
    let parent = path.parent().ok_or("state_unavailable")?;
    fs::create_dir_all(parent).map_err(|_| "state_unavailable")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .map_err(|_| "state_unavailable")?;
    }
    LockFile::try_acquire(&sibling(path, ".enrollment.lock")).ok_or("enrollment_busy")
}
fn read_bounded(path: &Path) -> Result<Vec<u8>, &'static str> {
    if fs::symlink_metadata(path)
        .map_err(|_| "state_unavailable")?
        .file_type()
        .is_symlink()
    {
        return Err("state_unavailable");
    }
    let mut raw = Vec::new();
    fs::File::open(path)
        .map_err(|_| "state_unavailable")?
        .take(LIMIT + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "state_unavailable")?;
    if raw.len() as u64 > LIMIT {
        return Err("state_unavailable");
    }
    Ok(raw)
}
fn installation_id(path: &Path) -> Result<Zeroizing<String>, &'static str> {
    let path = installation_path(path);
    if path
        .try_exists()
        .map_err(|_| "installation_id_unavailable")?
    {
        let raw = Zeroizing::new(read_bounded(&path)?);
        let id: String = serde_json::from_slice(&raw).map_err(|_| "installation_id_unavailable")?;
        if !valid_uuid(&id) {
            return Err("installation_id_unavailable");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .map_err(|_| "installation_id_unavailable")?;
        }
        return Ok(Zeroizing::new(id));
    }
    let id = Zeroizing::new(crate::uuid::generate_v4());
    atomic_write_json(&path, &id.as_str()).map_err(|_| "installation_id_unavailable")?;
    Ok(id)
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Owner {
    version: u8,
    server: String,
    key_id: String,
    tenant_id: String,
    machine_id: String,
    policy_sha256: String,
    refresh_after_seconds: u64,
}
fn digest(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}
fn read_owner(path: &Path) -> Result<Owner, &'static str> {
    let owner: Owner = serde_json::from_slice(&read_bounded(&sibling(path, ".enrollment.json"))?)
        .map_err(|_| "ownership_unavailable")?;
    if owner.version != 1
        || normalize_server(&owner.server)? != owner.server
        || !valid_uuid(&owner.tenant_id)
        || !valid_uuid(&owner.machine_id)
        || owner.policy_sha256 != digest(&read_bounded(path)?)
    {
        return Err("ownership_unavailable");
    }
    Ok(owner)
}
pub(crate) fn clear_owner(path: &Path) -> Result<(), &'static str> {
    match fs::remove_file(sibling(path, ".enrollment.json")) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("ownership_unavailable"),
    }
}
fn check_ownership(path: &Path, replace: bool) -> Result<(), &'static str> {
    if !replace && path.try_exists().map_err(|_| "state_unavailable")? && read_owner(path).is_err()
    {
        return Err("managed_bootstrap_requires_replace");
    }
    Ok(())
}
fn write_owned(
    path: &Path,
    policy: &PolicyResponse,
    server: &str,
    key_id: &str,
) -> Result<(), &'static str> {
    let bootstrap = policy.bootstrap(server, key_id)?;
    let raw = serde_json::to_vec(&bootstrap).map_err(|_| "invalid_delivery_policy")?;
    // Invalidate ownership first: interruption can never authorize refresh of an unrelated file.
    clear_owner(path)?;
    write_validated_bootstrap(&raw[..], path)?;
    let owner = Owner {
        version: 1,
        server: server.into(),
        key_id: key_id.into(),
        tenant_id: policy.tenant_id.clone(),
        machine_id: policy.machine_id.clone(),
        policy_sha256: digest(&read_bounded(path)?),
        refresh_after_seconds: refresh_interval(policy.refresh_after_seconds),
    };
    atomic_write_json(&sibling(path, ".enrollment.json"), &owner)
        .map_err(|_| "ownership_write_failed")
}
fn refresh_interval(seconds: u64) -> u64 {
    seconds.clamp(15 * 60, 24 * 60 * 60)
}
struct RefreshResult {
    changed: bool,
    after: u64,
}
fn refresh(
    path: &Path,
    store: &dyn MachineCredentialStore,
    transport: &mut dyn Transport,
) -> Result<RefreshResult, &'static str> {
    let _lock = policy_lock(path)?;
    let owner = read_owner(path)?;
    if transport.server() != owner.server {
        return Err("enrollment_changed");
    }
    let credential = store
        .load(&owner.key_id)
        .map_err(|_| "credential_unavailable")?;
    let reply = transport.request(
        "/worker/enrollment/delivery-policy",
        None,
        Some(&credential),
    )?;
    match reply.status {
        200 => {
            // Management can replace the file without taking our advisory lock.
            // Recheck after the network request before authorizing any write.
            if read_owner(path)? != owner {
                return Err("enrollment_changed");
            }
            let policy = PolicyResponse::parse(&reply.body)?;
            if policy.tenant_id != owner.tenant_id || policy.machine_id != owner.machine_id {
                return Err("delivery_identity_changed");
            }
            let expected = policy.bootstrap(&owner.server, &owner.key_id)?;
            let current: Value =
                serde_json::from_slice(&read_bounded(path)?).map_err(|_| "invalid_bootstrap")?;
            let changed = current != expected;
            if changed {
                write_owned(path, &policy, &owner.server, &owner.key_id)?;
            }
            Ok(RefreshResult {
                changed,
                after: refresh_interval(policy.refresh_after_seconds),
            })
        }
        // Authentication's legacy error bodies are intentionally never parsed.
        401 | 403 | 429 | 503 => Ok(RefreshResult {
            changed: false,
            after: 900.max(reply.retry_after.unwrap_or(0)),
        }),
        _ => Err("delivery_policy_unavailable"),
    }
}

/// Called only by the periodic telemetry worker, before loading its runtime so
/// that an enrollment with zero repositories can receive its first grant.
pub(crate) fn refresh_configured_delivery_policy() {
    static LAST: std::sync::Mutex<Option<(Instant, Duration)>> = std::sync::Mutex::new(None);
    let Ok(mut last) = LAST.try_lock() else {
        return;
    };
    if last.is_some_and(|(when, delay)| when.elapsed() < delay) {
        return;
    }
    *last = Some((Instant::now(), Duration::from_secs(900)));
    let Some(path) = default_policy_path() else {
        return;
    };
    let Ok(owner) = read_owner(&path) else {
        return;
    };
    let mut transport = HttpTransport::new(&owner.server);
    if let Ok(result) = refresh(
        &path,
        default_machine_credential_store().as_ref(),
        &mut transport,
    ) {
        *last = Some((Instant::now(), Duration::from_secs(result.after)));
        if result.changed {
            tracing::info!("enrollment delivery policy refreshed");
        }
    }
}

fn initial_policy(
    transport: &mut dyn Transport,
    credential: &MachineCredential,
    wait: &mut dyn Wait,
) -> Result<PolicyResponse, &'static str> {
    loop {
        let reply = transport.request("/worker/enrollment/delivery-policy", None, Some(credential));
        let delay = match reply {
            Ok(reply) if reply.status == 200 => return PolicyResponse::parse(&reply.body),
            Ok(reply) if matches!(reply.status, 429 | 503) => 5.max(reply.retry_after.unwrap_or(5)),
            Err(_) => 5,
            _ => {
                return Err(
                    "bootstrap_unavailable_credential_stored_revoke_machine_then_enroll_again",
                );
            }
        };
        let remaining = Duration::from_secs(600).saturating_sub(wait.elapsed());
        if Duration::from_secs(delay) >= remaining {
            return Err("bootstrap_timed_out_credential_stored_revoke_machine_then_enroll_again");
        }
        wait.sleep(Duration::from_secs(delay));
    }
}

fn enroll(
    options: &Options,
    path: &Path,
    store: &dyn MachineCredentialStore,
    transport: &mut dyn Transport,
    wait: &mut dyn Wait,
    output: &mut dyn Write,
) -> Result<(), &'static str> {
    let _lock = policy_lock(path)?;
    check_ownership(path, options.replace)?;
    let old_owner = read_owner(path).ok();
    let installation = installation_id(path)?;
    #[derive(Serialize)]
    struct StartRequest<'a> {
        installation_id: &'a str,
        display_name: &'a str,
        platform: &'a str,
    }
    let body = Zeroizing::new(
        serde_json::to_vec(&StartRequest {
            installation_id: installation.as_str(),
            display_name: &options.name,
            platform: std::env::consts::OS,
        })
        .map_err(|_| "start_failed")?,
    );
    let reply = transport.request("/enrollment/start", Some(&body), None)?;
    if reply.status != 200 {
        return Err("start_refused");
    }
    let start: StartResponse =
        serde_json::from_slice(&reply.body).map_err(|_| "invalid_start_response")?;
    let approval = start.approval_url()?;
    if approval.contains(installation.as_str()) {
        return Err("invalid_start_response");
    }
    writeln!(
        output,
        "user_code={}\napprove_at={}\nstatus=waiting_for_approval",
        start.user_code, approval
    )
    .map_err(|_| "output_unavailable")?;
    if !options.no_browser {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if crate::commands::login::open_browser(&approval).is_err() {
            writeln!(output, "status=open_the_approval_URL_in_your_browser")
                .map_err(|_| "output_unavailable")?;
        }
    }
    let mut collected = collect(transport, &start, wait)?;
    if collected.tenant_domain.contains(installation.as_str())
        || collected.tenant_domain.contains(&start.device_code)
    {
        return Err("invalid_approval_response");
    }
    let key_id =
        install_credential(collected.credential.as_bytes(), store).map_err(|_| STORE_FAILURE)?;
    if let Some(old) = old_owner
        && old.key_id != key_id
    {
        store
            .delete(&old.key_id)
            .map_err(|_| "old_credential_cleanup_failed")?;
    }
    let credential = MachineCredential::parse(std::mem::take(&mut collected.credential))
        .map_err(|_| STORE_FAILURE)?;
    let policy = initial_policy(transport, &credential, wait)?;
    if policy.machine_id != collected.machine_id {
        return Err("delivery_identity_changed");
    }
    check_ownership(path, options.replace)?;
    write_owned(path, &policy, &options.server, &key_id)?;
    writeln!(
        output,
        "machine_id={}\ntenant_domain={}\nkey_id={}\nrepositories={}",
        collected.machine_id,
        collected.tenant_domain,
        key_id,
        policy.repositories.len()
    )
    .map_err(|_| "output_unavailable")?;
    if policy.repositories.is_empty() {
        writeln!(
            output,
            "no repositories granted yet; your administrator grants them in Repository access"
        )
        .map_err(|_| "output_unavailable")?;
    }
    writeln!(output, "enroll=complete").map_err(|_| "output_unavailable")
}

#[cfg(test)]
mod tests;
