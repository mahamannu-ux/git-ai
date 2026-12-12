use super::*;
use crate::auth::machine_credentials::MemoryMachineCredentialStore;
use std::collections::VecDeque;

const MACHINE: &str = "10000000-0000-4000-8000-000000000020";
const TENANT: &str = "10000000-0000-4000-8000-000000000010";
const KEY: &str = "ABCDEFGHIJKLMNOP";
const CREDENTIAL: &str = "trk_v1.ABCDEFGHIJKLMNOP.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DEVICE: &str = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ";

fn policy(repositories: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"version":1,"tenant_id":TENANT,
        "machine_id":MACHINE,"repositories":repositories,"refresh_after_seconds":3600})).unwrap()
}
fn one_repo() -> serde_json::Value {
    serde_json::json!([{"repository_id":"10000000-0000-4000-8000-000000000101", "repository_url":"https://github.com/example/alpha"}])
}
fn reply(status: u16, body: Vec<u8>) -> Reply {
    Reply { status, body: zeroize::Zeroizing::new(body), retry_after: None }
}
fn error(code: &str) -> Result<Reply, &'static str> {
    Ok(reply(400, serde_json::to_vec(&serde_json::json!({"error":code})).unwrap()))
}
struct FakeTransport { replies: VecDeque<Result<Reply, &'static str>>, calls: Vec<String> }
impl Transport for FakeTransport {
    fn request(&mut self, path: &str, body: Option<&[u8]>, credential: Option<&MachineCredential>) -> Result<Reply, &'static str> {
        self.calls.push(path.to_string());
        if path == "/worker/enrollment/delivery-policy" {
            assert!(body.is_none());
            assert_eq!(credential.unwrap().expose(), CREDENTIAL);
        }
        self.replies.pop_front().expect("unexpected request")
    }
}
#[derive(Default)]
struct FakeWait { now: Duration, sleeps: Vec<Duration> }
impl Wait for FakeWait {
    fn elapsed(&self) -> Duration { self.now }
    fn sleep(&mut self, duration: Duration) { self.sleeps.push(duration); self.now += duration; }
}
fn start() -> StartResponse {
    serde_json::from_value(serde_json::json!({"device_code": DEVICE,"user_code":"BCDF-GHJK",
        "verification_uri":"https://console.example/enroll","expires_in":600,"interval":5})).unwrap()
}
fn approved() -> Result<Reply, &'static str> {
    Ok(reply(200, serde_json::to_vec(&serde_json::json!({"machine_id":MACHINE,"credential":CREDENTIAL,"tenant_domain":"example.invalid"})).unwrap()))
}

#[test]
fn poll_waits_for_pending_network_rate_limit_and_unavailable_then_slows_down() {
    let mut rate = reply(429, b"{}".to_vec()); rate.retry_after = Some(17);
    let mut transport = FakeTransport { replies: VecDeque::from([
        error("authorization_pending"), Err("network"), Ok(rate), Ok(reply(503,b"{}".to_vec())), error("slow_down"), approved()
    ]), calls: vec![] };
    let mut wait = FakeWait::default();
    let collected = collect(&mut transport, &start(), &mut wait).unwrap();
    assert_eq!(collected.machine_id, MACHINE);
    assert_eq!(wait.sleeps.iter().map(Duration::as_secs).collect::<Vec<_>>(), [5,5,5,17,5,10]);
}
#[test]
fn poll_terminal_errors_and_timeout() {
    for (code, expected) in [("expired_token","expired_token"),("access_denied","access_denied"),("unknown","poll_refused")] {
        let mut transport = FakeTransport { replies: VecDeque::from([error(code)]), calls: vec![] };
        assert_eq!(collect(&mut transport,&start(),&mut FakeWait::default()).err(),Some(expected));
    }
    let mut transport = FakeTransport { replies: (0..120).map(|_|error("authorization_pending")).collect(), calls: vec![] };
    assert_eq!(collect(&mut transport,&start(),&mut FakeWait::default()).err(),Some("timed_out"));
    assert_eq!(transport.calls.len(),119);
}
#[test]
fn policy_uses_only_local_destination_and_key_and_accepts_empty() {
    let parsed = PolicyResponse::parse(&policy(one_repo())).unwrap();
    let bootstrap = parsed.bootstrap("https://local.example",KEY).unwrap();
    assert_eq!(bootstrap["repositories"][0]["api_base_url"], "https://local.example");
    assert_eq!(bootstrap["repositories"][0]["credential_key_id"], KEY);
    let empty = PolicyResponse::parse(&policy(serde_json::json!([]))).unwrap();
    assert_eq!(empty.bootstrap("https://local.example",KEY).unwrap()["repositories"],serde_json::json!([]));
    for field in ["api_base_url","credential_key_id","extra"] {
        let mut bad: serde_json::Value = serde_json::from_slice(&policy(one_repo())).unwrap();
        bad[field] = serde_json::json!("https://evil.example");
        assert!(PolicyResponse::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
}
#[test]
fn policy_rejects_invalid_duplicate_unsorted_and_noncanonical_entries() {
    for url in ["http://github.com/example/alpha","https://user:pass@github.com/example/alpha","https://github.com/example/alpha.git","https://github.com/example/alpha?q=x","git@github.com:example/alpha"] {
        let mut repos = one_repo(); repos[0]["repository_url"] = serde_json::json!(url);
        assert!(PolicyResponse::parse(&policy(repos)).is_err(),"{url}");
    }
    let entry = one_repo()[0].clone();
    assert!(PolicyResponse::parse(&policy(serde_json::json!([entry,entry]))).is_err());
    assert!(PolicyResponse::parse(&policy(serde_json::json!(vec![entry;501]))).is_err());
}
#[test]
fn managed_bootstrap_requires_replace_and_managed_install_revokes_ownership() {
    let temp = tempfile::tempdir().unwrap(); let path = temp.path().join("policy.json");
    let value = PolicyResponse::parse(&policy(one_repo())).unwrap().bootstrap("https://local.example",KEY).unwrap();
    crate::commands::fleet::install_bootstrap(&serde_json::to_vec(&value).unwrap()[..],&path).unwrap();
    assert_eq!(check_ownership(&path,false).err(),Some("managed_bootstrap_requires_replace"));
    assert!(check_ownership(&path,true).is_ok());
    write_owned(&path,&PolicyResponse::parse(&policy(one_repo())).unwrap(),"https://local.example",KEY).unwrap();
    assert!(check_ownership(&path,false).is_ok());
    crate::commands::fleet::install_bootstrap(&serde_json::to_vec(&value).unwrap()[..],&path).unwrap();
    assert!(read_owner(&path).is_err());
}
#[test]
fn refresh_changes_only_the_set_and_retains_file_on_401_and_managed_takeover() {
    let temp = tempfile::tempdir().unwrap(); let path = temp.path().join("policy.json");
    write_owned(&path,&PolicyResponse::parse(&policy(serde_json::json!([]))).unwrap(),"https://local.example",KEY).unwrap();
    let store = MemoryMachineCredentialStore::default();
    crate::commands::fleet::install_credential(CREDENTIAL.as_bytes(),&store).unwrap();
    let before = std::fs::read(&path).unwrap();
    let mut transport = FakeTransport { replies: VecDeque::from([Ok(reply(401,b"{\"error\":\"Invalid X-API-Key\"}".to_vec())),Ok(reply(200,policy(one_repo()))),Ok(reply(200,policy(one_repo())))]),calls: vec![] };
    assert_eq!(refresh(&path,&store,&mut transport).unwrap().changed,false);
    assert_eq!(std::fs::read(&path).unwrap(),before);
    assert!(store.load(KEY).is_ok());
    assert!(refresh(&path,&store,&mut transport).unwrap().changed);
    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
    assert!(!refresh(&path,&store,&mut transport).unwrap().changed);
    assert_eq!(std::fs::metadata(&path).unwrap().modified().unwrap(),modified);
    std::fs::write(&path,b"managed replacement").unwrap();
    assert!(refresh(&path,&store,&mut transport).is_err());
    assert_eq!(transport.calls.len(),3);
}
#[test]
fn enrollment_keeps_secrets_out_of_output_and_files_and_reuses_installation_id() {
    let temp = tempfile::tempdir().unwrap(); let path = temp.path().join("policy.json");
    let installation = installation_id(&path).unwrap();
    assert_eq!(installation_id(&path).unwrap(),installation);
    let store = MemoryMachineCredentialStore::default();
    let mut transport = FakeTransport { replies: VecDeque::from([Ok(reply(200,serde_json::to_vec(&start()).unwrap())),approved(),Ok(reply(200,policy(serde_json::json!([]))))]), calls: vec![] };
    let options = Options::parse(&["--server".into(),"https://local.example/".into(),"--no-browser".into()]).unwrap();
    let mut output = Vec::new();
    enroll(&options,&path,&store,&mut transport,&mut FakeWait::default(),&mut output).unwrap();
    let output = String::from_utf8(output).unwrap();
    for secret in [CREDENTIAL,DEVICE,installation.as_str()] { assert!(!output.contains(secret)); }
    for entry in std::fs::read_dir(temp.path()).unwrap() {
        let raw = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(!raw.windows(CREDENTIAL.len()).any(|x|x==CREDENTIAL.as_bytes()));
        assert!(!raw.windows(DEVICE.len()).any(|x|x==DEVICE.as_bytes()));
    }
    assert!(output.contains("no repositories granted yet"));
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(installation_path(&path)).unwrap().permissions().mode() & 0o777,0o600);
    }
}
#[test]
fn server_validation_and_advisory_clamp() {
    for bad in ["http://outside.example","https://u:p@api.example","https://api.example?q=x","https://api.example#x","file:///tmp/api"] {
        assert!(normalize_server(bad).is_err());
    }
    assert_eq!(normalize_server("https://api.example/").unwrap(),"https://api.example");
    assert_eq!(refresh_interval(0),900);
    assert_eq!(refresh_interval(u64::MAX),86400);
}
