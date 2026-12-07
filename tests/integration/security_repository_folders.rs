//! W62: the daemon remembers an enrolled repository's working tree, so a Numbat
//! finding raised in it (which carries only `project_path_hash`) is matched to
//! the enrolled repository ID.

use crate::repos::test_file::ExpectedLineExt;
use crate::repos::test_repo::TestRepo;
use git_ai::security::delivery_queue::SecurityRecordQueue;
use git_ai::security::records::hash_project_path;
use git_ai::security::repository_folders::enrolled_path_hashes;
use serde_json::json;
use std::collections::HashMap;
use std::fs;

const ENROLLED_URL: &str = "https://github.com/example/w62-enrolled";
const REPOSITORY_ID: &str = "22222222-2222-4222-8222-222222222222";

fn remembered_folders(repo: &TestRepo) -> Vec<(String, String)> {
    let db = repo
        .daemon_home_path()
        .join(".git-ai/internal/security-findings.db");
    if !db.exists() {
        return Vec::new();
    }
    SecurityRecordQueue::open_at_path(&db)
        .expect("security database should open")
        .repository_folders()
        .expect("repository folders should read")
}

fn edit_with_ai_checkpoint_and_commit(repo: &TestRepo) {
    let file_path = repo.path().join("app.txt");
    fs::write(&file_path, "base\n").unwrap();
    repo.stage_all_and_commit("Initial commit").unwrap();
    let mut file = repo.filename("app.txt");
    file.assert_committed_lines(lines!["base".unattributed_human()]);

    fs::write(&file_path, "base\nai line\n").unwrap();
    repo.git_ai(&["checkpoint", "mock_ai", "app.txt"]).unwrap();
    repo.stage_all_and_commit("AI edit").unwrap();
    file.assert_committed_lines(lines!["base".unattributed_human(), "ai line".ai()]);
    repo.sync_daemon();
}

#[test]
fn enrolled_working_tree_is_remembered_and_matches_numbats_hash() {
    let delivery_dir = tempfile::tempdir().unwrap();
    let policy_path = delivery_dir.path().join("trackai-delivery-policy.json");
    fs::write(
        &policy_path,
        json!({
            "version": 1,
            "repositories": [{
                "repository_url": ENROLLED_URL,
                "repository_id": REPOSITORY_ID,
                "tenant_id": "11111111-1111-4111-8111-111111111111",
                "api_base_url": "http://127.0.0.1:1",
                "credential_key_id": "abcdefghijklmnop",
            }],
        })
        .to_string(),
    )
    .unwrap();
    let policy = policy_path.to_string_lossy().into_owned();
    let repo =
        TestRepo::new_with_daemon_env(&[("GIT_AI_TRACKAI_DELIVERY_POLICY_PATH", policy.as_str())]);
    repo.git(&["remote", "add", "origin", ENROLLED_URL])
        .unwrap();

    edit_with_ai_checkpoint_and_commit(&repo);

    let folders = remembered_folders(&repo);
    assert_eq!(folders.len(), 1, "one working tree remembered once");
    assert_eq!(folders[0].1, ENROLLED_URL);

    // A finding from an agent started in the repository root resolves to its ID;
    // the same path under another enrolled list does not.
    let hashes = enrolled_path_hashes(
        &folders,
        &HashMap::from([(ENROLLED_URL.to_string(), REPOSITORY_ID.to_string())]),
    );
    let agent_cwd = repo.canonical_path().to_string_lossy().into_owned();
    assert_eq!(
        hashes
            .get(&hash_project_path(&agent_cwd))
            .map(String::as_str),
        Some(REPOSITORY_ID)
    );
    assert!(enrolled_path_hashes(&folders, &HashMap::new()).is_empty());
}

#[test]
fn without_a_trackai_delivery_policy_no_folder_is_remembered() {
    let repo = TestRepo::new();
    repo.git(&["remote", "add", "origin", ENROLLED_URL])
        .unwrap();

    edit_with_ai_checkpoint_and_commit(&repo);

    assert!(remembered_folders(&repo).is_empty());
}
