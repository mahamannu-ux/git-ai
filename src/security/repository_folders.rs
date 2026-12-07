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
/// once per `REFRESH` (which keeps its "last seen" time honest for eviction).
static NOTED: Mutex<Option<HashMap<PathBuf, Instant>>> = Mutex::new(None);
const REFRESH: Duration = Duration::from_secs(24 * 60 * 60);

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
pub fn enrolled_path_hashes_in(
    queue: &SecurityRecordQueue,
    enrolled: &HashMap<String, String>,
) -> Result<HashMap<String, String>, GitAiError> {
    if enrolled.is_empty() {
        return Ok(HashMap::new());
    }
    Ok(enrolled_path_hashes(&queue.repository_folders()?, enrolled))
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
