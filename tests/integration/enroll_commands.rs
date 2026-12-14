use crate::repos::test_repo::{DaemonTestScope, TestRepo};

#[test]
fn enroll_help_and_invalid_server_do_not_need_a_daemon_or_echo_input() {
    let repo = TestRepo::new_with_daemon_scope(DaemonTestScope::NoDaemon);
    let help = repo.git_ai(&["enroll", "--help"]).unwrap();
    assert!(help.contains("--server"));
    let secret = "do-not-echo-this";
    let error = repo
        .git_ai(&[
            "enroll",
            "--server",
            &format!("https://{secret}@example.invalid"),
        ])
        .unwrap_err();
    assert!(error.contains("invalid_server"));
    assert!(!error.contains(secret));
    assert!(
        !repo
            .test_home_path()
            .join(".git-ai/enrollment-installation-id.json")
            .exists()
    );
}
#[test]
fn enroll_refuses_a_managed_bootstrap_before_starting_device_authorization() {
    let repo = TestRepo::new_with_daemon_scope(DaemonTestScope::NoDaemon);
    let policy = b"{\"version\":1,\"repositories\":[]}";
    repo.git_ai_with_stdin(&["fleet", "bootstrap", "install"], policy)
        .unwrap();
    let path = repo
        .test_home_path()
        .join(".git-ai/trackai-delivery-policy.json");
    let before = std::fs::read(&path).unwrap();
    let error = repo
        .git_ai(&[
            "enroll",
            "--server",
            "https://example.invalid",
            "--no-browser",
        ])
        .unwrap_err();
    assert!(error.contains("managed_bootstrap_requires_replace"));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(
        !repo
            .test_home_path()
            .join(".git-ai/enrollment-installation-id.json")
            .exists()
    );
}
