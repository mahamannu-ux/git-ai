//! A line an untracked (`human`) checkpoint recorded stays untracked at commit. No step that
//! fills gaps in the attribution may give it to an AI (W49). Each test names the step that
//! would claim the line. Files are written directly to control each checkpoint.

use crate::repos::test_file::ExpectedLineExt;
use crate::repos::test_repo::TestRepo;
use crate::session_event_attribution::{
    file_mtime_secs, insert_bash_call, insert_session_event, isolated_bash_history_db_path,
    isolated_metrics_db_path,
};
use std::fs;

const FILE: &str = "app.txt";
const REPO_URL: &str = "https://github.com/example/recorded-human-lines";

fn write_as(repo: &TestRepo, contents: &str, checkpoint: &str) {
    fs::write(repo.path().join(FILE), contents).unwrap();
    repo.git_ai(&["checkpoint", checkpoint, FILE]).unwrap();
}

fn commit_base(repo: &TestRepo) {
    fs::write(repo.path().join(FILE), "base\n").unwrap();
    repo.stage_all_and_commit("Base").unwrap();
    repo.filename(FILE)
        .assert_committed_lines(crate::lines!["base".unattributed_human()]);
}

#[test]
fn test_gap_fill_keeps_recorded_lines_inside_one_ai_edit() {
    let repo = TestRepo::new();
    commit_base(&repo);
    write_as(&repo, "base\nai 1\nai 2\n", "mock_ai");
    write_as(&repo, "base\nai 1\nh 1\nh 2\nh 3\nh 4\nai 2\n", "human");
    repo.stage_all_and_commit("Human lines inside an AI edit")
        .unwrap();
    repo.filename(FILE).assert_committed_lines(crate::lines![
        "base".unattributed_human(),
        "ai 1".ai(),
        "h 1".unattributed_human(),
        "h 2".unattributed_human(),
        "h 3".unattributed_human(),
        "h 4".unattributed_human(),
        "ai 2".ai(),
    ]);
}

#[test]
fn test_gap_fill_keeps_recorded_line_with_the_text_of_an_ai_line() {
    let repo = TestRepo::new();
    commit_base(&repo);
    write_as(&repo, "base\nfn a() {\n}\n", "mock_ai");
    write_as(&repo, "base\nfn a() {\n}\nfn h() {\n}\n", "human");
    repo.stage_all_and_commit("Human repeats an AI line")
        .unwrap();
    repo.filename(FILE).assert_committed_lines(crate::lines![
        "base".unattributed_human(),
        "fn a() {".ai(),
        "}".ai(),
        "fn h() {".unattributed_human(),
        "}".unattributed_human(),
    ]);
}

#[test]
fn test_line_recorded_before_an_ai_edit_stays_untracked() {
    let repo = TestRepo::new();
    commit_base(&repo);
    write_as(&repo, "base\nhuman\n", "human");
    write_as(&repo, "base\nhuman\nai\n", "mock_ai");
    repo.stage_all_and_commit("Human then AI").unwrap();
    repo.filename(FILE).assert_committed_lines(crate::lines![
        "base".unattributed_human(),
        "human".unattributed_human(),
        "ai".ai(),
    ]);
}

#[test]
fn test_recorded_last_line_without_newline_stays_untracked() {
    // Appending to an unterminated line changes its bytes, not who recorded it.
    let repo = TestRepo::new();
    commit_base(&repo);
    write_as(&repo, "base\nai 1", "mock_ai");
    write_as(&repo, "base\nai 1\nhuman", "human");
    write_as(&repo, "base\nai 1\nhuman\nai 2\n", "mock_ai");
    repo.stage_all_and_commit("AI around\n\nCo-Authored-By: Claude <noreply@anthropic.com>")
        .unwrap();
    repo.filename(FILE).assert_committed_lines(crate::lines![
        "base".unattributed_human(),
        "ai 1".ai(),
        "human".unattributed_human(),
        "ai 2".ai(),
    ]);
}

#[test]
fn test_commit_trailer_claims_only_lines_no_checkpoint_recorded() {
    let repo = TestRepo::new();
    commit_base(&repo);
    write_as(&repo, "base\nrecorded\n", "human");
    fs::write(repo.path().join(FILE), "base\nrecorded\nunseen\n").unwrap();
    repo.stage_all_and_commit("Trailer\n\nCo-Authored-By: Claude <noreply@anthropic.com>")
        .unwrap();
    repo.filename(FILE).assert_committed_lines(crate::lines![
        "base".unattributed_human(),
        "recorded".unattributed_human(),
        "unseen".ai(),
    ]);
}

#[test]
fn test_nearby_session_event_does_not_claim_recorded_line() {
    let (_db_dir, db_path) = isolated_metrics_db_path();
    let repo = TestRepo::new_with_daemon_env(&[("GIT_AI_TEST_METRICS_DB_PATH", &db_path)]);
    repo.git(&["remote", "add", "origin", REPO_URL]).unwrap();
    commit_base(&repo);
    write_as(&repo, "base\nrecorded\n", "human");
    fs::write(repo.path().join(FILE), "base\nrecorded\nunseen\n").unwrap();
    let mtime = file_mtime_secs(&repo.path().join(FILE));
    insert_session_event(&db_path, mtime, "session", "tool", Some(REPO_URL));
    repo.stage_all_and_commit("Near an agent event").unwrap();
    repo.filename(FILE).assert_committed_lines(crate::lines![
        "base".unattributed_human(),
        "recorded".unattributed_human(),
        "unseen".ai(),
    ]);
}

#[test]
fn test_nearby_bash_call_does_not_claim_recorded_line() {
    let (_db_dir, db_path) = isolated_bash_history_db_path();
    let repo = TestRepo::new_with_daemon_env(&[("GIT_AI_TEST_BASH_CHECKPOINT_DB_PATH", &db_path)]);
    commit_base(&repo);
    write_as(&repo, "base\nrecorded\n", "human");
    fs::write(repo.path().join(FILE), "base\nrecorded\nunseen\n").unwrap();
    let mtime = file_mtime_secs(&repo.path().join(FILE));
    let workdir = repo.canonical_path().to_string_lossy().to_string();
    insert_bash_call(&db_path, &workdir, mtime, "session", "tool");
    repo.stage_all_and_commit("Near a bash call").unwrap();
    repo.filename(FILE).assert_committed_lines(crate::lines![
        "base".unattributed_human(),
        "recorded".unattributed_human(),
        "unseen".ai(),
    ]);
}

#[test]
fn test_amend_keeps_recorded_lines_untracked() {
    let repo = TestRepo::new();
    commit_base(&repo);
    write_as(&repo, "base\nai 1\nai 2\n", "mock_ai");
    repo.stage_all_and_commit("AI").unwrap();
    write_as(&repo, "base\nai 1\nhuman\nai 2\n", "human");
    repo.git(&["add", "-A"]).unwrap();
    repo.git(&["commit", "--amend", "--no-edit"]).unwrap();
    repo.filename(FILE).assert_committed_lines(crate::lines![
        "base".unattributed_human(),
        "ai 1".ai(),
        "human".unattributed_human(),
        "ai 2".ai(),
    ]);
}

#[test]
fn test_recorded_lines_survive_a_commit_of_another_file() {
    // Uncommitted work is carried over to the new HEAD, and the record with it.
    for ai_lines in [true, false] {
        let repo = TestRepo::new();
        commit_base(&repo);
        if ai_lines {
            write_as(&repo, "base\nai 1\nai 2\n", "mock_ai");
            write_as(&repo, "base\nai 1\nhuman\nai 2\n", "human");
        } else {
            write_as(&repo, "base\nhuman\n", "human");
        }
        fs::write(repo.path().join("other.txt"), "other\n").unwrap();
        repo.git(&["add", "other.txt"]).unwrap();
        repo.commit("Other file first").unwrap();

        repo.stage_all_and_commit("Then\n\nCo-Authored-By: Claude <noreply@anthropic.com>")
            .unwrap();
        let expected = if ai_lines {
            crate::lines![
                "base".unattributed_human(),
                "ai 1".ai(),
                "human".unattributed_human(),
                "ai 2".ai(),
            ]
        } else {
            crate::lines!["base".unattributed_human(), "human".unattributed_human()]
        };
        repo.filename(FILE).assert_committed_lines(expected);
    }
}

crate::reuse_tests_in_worktree!(
    test_gap_fill_keeps_recorded_lines_inside_one_ai_edit,
    test_commit_trailer_claims_only_lines_no_checkpoint_recorded,
    test_amend_keeps_recorded_lines_untracked,
    test_recorded_lines_survive_a_commit_of_another_file,
);
