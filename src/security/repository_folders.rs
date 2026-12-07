//! W62: which enrolled repository a Numbat record belongs to.
//!
//! Numbat records the agent's working folder only as `project_path_hash`. The
//! daemon remembers each working-tree folder it processes a checkpoint or commit
//! for, with the folder's normalized remote URL, in the local security database.
//! The shipper hashes the folders of enrolled repositories exactly as Numbat does
//! (`records::hash_project_path`) and matches findings by hash. Folders stay on
//! this machine: they are never uploaded or logged, and an unmatched hash stays
//! `not_enrolled`.

use crate::error::GitAiError;
use crate::git::repository::Repository;
use crate::metrics::delivery::MetricDeliveryRuntime;
use crate::security::delivery_queue::SecurityRecordQueue;
use crate::security::records::hash_project_path;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Folders this daemon run has handled, and when, so a folder is written at most
/// once per `REFRESH`. The refresh keeps "last seen" honest for eviction and
/// picks up a folder whose remote changed (a reused checkout) within minutes.
static NOTED: Mutex<Option<HashMap<PathBuf, Instant>>> = Mutex::new(None);
const REFRESH: Duration = Duration::from_secs(10 * 60);

/// Hash of each enrolled repository's folders to its TrackAI repository ID.
/// A folder reached through a symlink is also matched under its real path,
/// since agents may report either.
pub fn enrolled_path_hashes(
    folders: &[(String, String)],
    enrolled: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut hashes = HashMap::new();
    for (folder, repository_url) in folders {
        let Some(id) = enrolled.get(repository_url) else {
            continue;
        };
        let real = std::fs::canonicalize(folder)
            .ok()
            .map(|real| real.to_string_lossy().into_owned());
        for spelling in std::iter::once(folder.as_str()).chain(real.as_deref()) {
            let hash = hash_project_path(spelling);
            if !hash.is_empty() {
                hashes.insert(hash, id.clone());
            }
        }
    }
    hashes
}

/// The map to project records with, from the folders remembered in `queue`.
/// Reads nothing when no repository is enrolled.
///
/// A remembered folder can go stale: the checkout is deleted, its remote is
/// changed or removed, or the folder is reused for another repository. Every
/// folder remembered for an enrolled repository is therefore checked against
/// its current remote (the repository's config file, no git process) before it
/// is matched; a folder that no longer is that repository's working tree is
/// forgotten and matches nothing, so it can never carry the old repository ID.
/// Only folders of enrolled repositories are checked, so the cost follows the
/// enrolled checkouts on this machine, not every folder remembered.
pub fn enrolled_path_hashes_in(
    queue: &SecurityRecordQueue,
    enrolled: &HashMap<String, String>,
) -> Result<HashMap<String, String>, GitAiError> {
    if enrolled.is_empty() {
        return Ok(HashMap::new());
    }
    let mut current = Vec::new();
    for (folder, repository_url) in queue.repository_folders()? {
        if !enrolled.contains_key(&repository_url) {
            continue;
        }
        if current_remote(&folder).as_deref() == Some(repository_url.as_str()) {
            current.push((folder, repository_url));
        } else {
            queue.forget_repository_folder(&folder)?;
        }
    }
    Ok(enrolled_path_hashes(&current, enrolled))
}

/// The normalized remote URL of the repository whose working tree is exactly
/// `folder`, read from its config file without starting git.
fn current_remote(folder: &str) -> Option<String> {
    let path = std::path::Path::new(folder);
    let repo = crate::git::repository::discover_repository_in_path_no_git_exec(path).ok()?;
    // Discovery walks up: a deleted checkout inside another repository must not
    // borrow the outer repository's remote.
    if repo.workdir().ok()? != path {
        return None;
    }
    crate::repo_url::resolve_repo_url_from_repo(&repo)
}

/// Remembers `repo`'s working tree for enrollment matching. Runs in the
/// daemon's checkpoint and post-commit processing, never on trace2 ingestion.
/// For a folder already handled in the last day it is one in-memory lookup;
/// otherwise it reads the delivery policy and the repository's config file (no
/// git process) and writes one row. Does nothing without a TrackAI delivery
/// policy (installing one restarts the daemon). A folder without a remote is
/// tried again at its next checkpoint.
pub fn note(repo: &Repository) {
    let Ok(folder) = repo.workdir() else {
        return;
    };
    let handled = |noted: &mut Option<HashMap<PathBuf, Instant>>| {
        noted
            .get_or_insert_with(HashMap::new)
            .insert(folder.clone(), Instant::now());
    };
    {
        let Ok(noted) = NOTED.lock() else {
            return;
        };
        if noted
            .as_ref()
            .and_then(|noted| noted.get(&folder))
            .is_some_and(|at| at.elapsed() < REFRESH)
        {
            return;
        }
    }
    if MetricDeliveryRuntime::load_managed_bootstrap().is_none() {
        if let Ok(mut noted) = NOTED.lock() {
            handled(&mut noted);
        }
        return;
    }
    let Some(repository_url) = crate::repo_url::resolve_repo_url_from_repo(repo) else {
        return;
    };
    let written = crate::daemon::DaemonConfig::from_env_or_default_paths().and_then(|config| {
        SecurityRecordQueue::note_repository_folder_at(
            &config.internal_dir,
            &folder.to_string_lossy(),
            &repository_url,
            chrono::Utc::now(),
        )
    });
    match written {
        Ok(()) => {
            if let Ok(mut noted) = NOTED.lock() {
                handled(&mut noted);
            }
        }
        Err(error) => tracing::debug!(%error, "security repository folder not remembered"),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    const ENROLLED: &str = "https://github.com/acme/enrolled";
    const ENROLLED_ID: &str = "11111111-1111-4111-8111-111111111111";

    fn git(dir: &std::path::Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    }

    /// A checkout at `dir` with `origin` set to `url`; returns the folder as
    /// the daemon records it (the repository's working tree).
    fn checkout(dir: &std::path::Path, url: Option<&str>) -> String {
        std::fs::create_dir_all(dir).unwrap();
        git(dir, &["init", "-q"]);
        if let Some(url) = url {
            git(dir, &["remote", "add", "origin", url]);
        }
        let repo = crate::git::repository::discover_repository_in_path_no_git_exec(dir).unwrap();
        repo.workdir().unwrap().to_string_lossy().into_owned()
    }

    /// Whether a finding raised in `folder` would be matched, and to what ID.
    fn matched(queue: &SecurityRecordQueue, folder: &str) -> Option<String> {
        let enrolled = HashMap::from([(ENROLLED.to_string(), ENROLLED_ID.to_string())]);
        enrolled_path_hashes_in(queue, &enrolled)
            .unwrap()
            .get(&hash_project_path(folder))
            .cloned()
    }

    #[test]
    fn stale_folders_never_carry_the_old_repository_id() {
        let temp = tempfile::tempdir().unwrap();
        let mut queue = SecurityRecordQueue::open_at_path(&temp.path().join("queue.db")).unwrap();
        let remember = |queue: &mut SecurityRecordQueue, folder: &str| {
            queue
                .note_repository_folder(folder, ENROLLED, chrono::Utc::now())
                .unwrap();
        };

        // Unchanged checkout: matched.
        let kept = checkout(&temp.path().join("kept"), Some(ENROLLED));
        remember(&mut queue, &kept);
        assert_eq!(matched(&queue, &kept).as_deref(), Some(ENROLLED_ID));

        // Remote changed to another repository: unmatched and forgotten.
        let changed = checkout(&temp.path().join("changed"), Some(ENROLLED));
        remember(&mut queue, &changed);
        git(
            std::path::Path::new(&changed),
            &[
                "remote",
                "set-url",
                "origin",
                "https://github.com/acme/other",
            ],
        );
        // Remote removed.
        let removed = checkout(&temp.path().join("removed"), Some(ENROLLED));
        remember(&mut queue, &removed);
        git(
            std::path::Path::new(&removed),
            &["remote", "remove", "origin"],
        );
        // Folder reused: the enrolled checkout is deleted and another
        // repository is cloned into the same path.
        let reused = checkout(&temp.path().join("reused"), Some(ENROLLED));
        remember(&mut queue, &reused);
        std::fs::remove_dir_all(&reused).unwrap();
        checkout(
            std::path::Path::new(&reused),
            Some("https://github.com/acme/other"),
        );
        // Checkout deleted inside another (enrolled) repository: discovery
        // would find the outer one, which must not lend its remote.
        let nested = format!("{kept}/deleted-subcheckout");
        remember(&mut queue, &nested);

        for stale in [&changed, &removed, &reused, &nested] {
            assert_eq!(matched(&queue, stale), None, "{stale}");
        }
        let left: Vec<String> = queue
            .repository_folders()
            .unwrap()
            .into_iter()
            .map(|(folder, _)| folder)
            .collect();
        assert_eq!(left, vec![kept.clone()], "stale folders are forgotten");
        assert_eq!(matched(&queue, &kept).as_deref(), Some(ENROLLED_ID));
    }

    #[test]
    fn only_enrolled_repositories_are_matched_under_both_spellings() {
        let temp = tempfile::tempdir().unwrap();
        let real = temp.path().join("real-repo");
        std::fs::create_dir(&real).unwrap();
        let link = temp.path().join("linked-repo");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let link = link.to_string_lossy().into_owned();
        let folders = vec![
            (link.clone(), "https://github.com/acme/enrolled".to_string()),
            (
                "/work/other".to_string(),
                "https://github.com/acme/other".to_string(),
            ),
        ];
        let enrolled = HashMap::from([(
            "https://github.com/acme/enrolled".to_string(),
            "11111111-1111-4111-8111-111111111111".to_string(),
        )]);
        let hashes = enrolled_path_hashes(&folders, &enrolled);
        let id = |path: &str| hashes.get(&hash_project_path(path)).cloned();
        let real = std::fs::canonicalize(&real).unwrap();
        for spelling in [link.as_str(), &real.to_string_lossy()] {
            assert_eq!(
                id(spelling).as_deref(),
                Some("11111111-1111-4111-8111-111111111111"),
                "{spelling}"
            );
        }
        assert_eq!(id("/work/other"), None, "not enrolled");
        assert!(enrolled_path_hashes(&folders, &HashMap::new()).is_empty());
    }
}
