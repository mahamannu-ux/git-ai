//! W67 (known failure, kept ignored until investigated): in one file, a line written
//! after an AI checkpoint is attributed to that AI at commit, even after the daemon has
//! processed the AI checkpoint and even when an untracked (`human`) checkpoint
//! captured the line. Expected: the line is untracked. In a different file the same
//! line is untracked, as expected.

use crate::repos::test_file::ExpectedLineExt;
use crate::repos::test_repo::TestRepo;
use std::fs;

fn ai_line_then_unchecked_line(untracked_checkpoint: bool) {
    let repo = TestRepo::new();
    let path = repo.path().join("app.txt");
    fs::write(&path, "ai line\n").unwrap();
    repo.git_ai(&["checkpoint", "mock_ai", "app.txt"]).unwrap();
    repo.sync_daemon();
    fs::write(&path, "ai line\nunchecked line\n").unwrap();
    if untracked_checkpoint {
        repo.git_ai(&["checkpoint", "human", "app.txt"]).unwrap();
    }
    repo.stage_all_and_commit("commit").unwrap();
    repo.filename("app.txt")
        .assert_committed_lines(crate::lines![
            "ai line".ai(),
            "unchecked line".unattributed_human(),
        ]);
}

#[test]
#[ignore = "W67: known failure, the unchecked line is attributed to mock_ai"]
fn test_w67_line_with_no_checkpoint_after_ai_checkpoint_is_untracked() {
    ai_line_then_unchecked_line(false);
}

#[test]
#[ignore = "W67: known failure, the unchecked line is attributed to mock_ai"]
fn test_w67_line_with_untracked_checkpoint_after_ai_checkpoint_is_untracked() {
    ai_line_then_unchecked_line(true);
}
