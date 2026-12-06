//! W62: which enrolled repository a Numbat record belongs to.
//!
//! Numbat records the agent's working folder only as `project_path_hash`. The
//! daemon remembers each working-tree folder it processes a checkpoint or commit
//! for, with the folder's normalized remote URL, in the local security database.
//! The shipper hashes the folders of enrolled repositories exactly as Numbat does
//! and matches findings by hash. Folders stay on this machine: they are never
//! uploaded or logged, and an unmatched hash stays `not_enrolled`.

use crate::error::GitAiError;
use crate::git::repository::Repository;
use crate::metrics::delivery::MetricDeliveryRuntime;
use crate::security::delivery_queue::SecurityRecordQueue;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Folders already remembered by this daemon, so each is written once per run.
static NOTED: Mutex<Option<HashSet<PathBuf>>> = Mutex::new(None);

/// Numbat's `model.HashPath` (numbat `20a5a52` `internal/model/event.go`):
/// trim, turn `\` into `/`, clean the path like Go's `path.Clean`, then
/// `"sha256:" + hex`. An empty path has no hash.
pub fn numbat_path_hash(path: &str) -> Option<String> {
    let path = path.trim();
    if path.is_empty() {
        return None;
    }
    let clean = go_path_clean(&path.replace('\\', "/"));
    Some(format!("sha256:{:x}", Sha256::digest(clean.as_bytes())))
}

/// Go's `path.Clean` (slash-only): drops empty and `.` segments, resolves `..`
/// (a rooted path cannot climb above `/`), and returns `.` for nothing.
fn go_path_clean(path: &str) -> String {
    let rooted = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| *last != "..") {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                }
            }
            _ => parts.push(part),
        }
    }
    let joined = parts.join("/");
    match (rooted, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".to_string(),
        (false, false) => joined,
    }
}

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
            if let Some(hash) = numbat_path_hash(spelling) {
                hashes.insert(hash, id.clone());
            }
        }
    }
    hashes
}

/// The map the shipper and the day-one scan project records with. Empty when
/// nothing is enrolled or the local database cannot be read.
pub fn configured_enrolled_path_hashes(
    runtime: Option<&MetricDeliveryRuntime>,
) -> HashMap<String, String> {
    let Some(enrolled) = runtime
        .map(MetricDeliveryRuntime::enrolled_repository_ids)
        .filter(|enrolled| !enrolled.is_empty())
    else {
        return HashMap::new();
    };
    match open_configured_queue().and_then(|queue| queue.repository_folders()) {
        Ok(folders) => enrolled_path_hashes(&folders, &enrolled),
        Err(error) => {
            tracing::debug!(%error, "security repository folders unreadable");
            HashMap::new()
        }
    }
}

/// Remembers `repo`'s working tree for enrollment matching. Runs in the
/// daemon's checkpoint and post-commit processing, never on trace2 ingestion:
/// after the first call for a folder it is one in-memory lookup. Reads only the
/// repository's config file (no git process). Does nothing without a TrackAI
/// delivery policy.
pub fn note(repo: &Repository) {
    let Ok(folder) = repo.workdir() else {
        return;
    };
    {
        let Ok(mut noted) = NOTED.lock() else {
            return;
        };
        if !noted
            .get_or_insert_with(HashSet::new)
            .insert(folder.clone())
        {
            return;
        }
    }
    if MetricDeliveryRuntime::load_managed_bootstrap().is_none() {
        return;
    }
    let Some(repository_url) = crate::repo_url::resolve_repo_url_from_repo(repo) else {
        return;
    };
    if let Err(error) = remember(&folder, &repository_url) {
        tracing::debug!(%error, "security repository folder not remembered");
        if let Ok(mut noted) = NOTED.lock()
            && let Some(noted) = noted.as_mut()
        {
            noted.remove(&folder);
        }
    }
}

fn remember(folder: &Path, repository_url: &str) -> Result<(), GitAiError> {
    open_configured_queue()?.note_repository_folder(
        &folder.to_string_lossy(),
        repository_url,
        chrono::Utc::now(),
    )
}

fn open_configured_queue() -> Result<SecurityRecordQueue, GitAiError> {
    let config = crate::daemon::DaemonConfig::from_env_or_default_paths()?;
    std::fs::create_dir_all(&config.internal_dir)?;
    SecurityRecordQueue::open_at_path(&config.internal_dir.join("security-findings.db"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPO_HASH: &str =
        "sha256:1e085bfea3e9317ff365368f83e12637f731b1354db8e4aaebae6594167908e7";

    /// Expected values printed by numbat `20a5a52`'s own `HashPath` code.
    #[test]
    fn hashes_paths_exactly_as_numbat_does() {
        for (path, expected) in [
            ("/Users/dev/work/repo", Some(REPO_HASH)),
            ("/Users/dev/work/repo/", Some(REPO_HASH)),
            (" /Users/dev//work/./repo/sub/.. ", Some(REPO_HASH)),
            (
                r"C:\Users\dev\repo",
                Some("sha256:ccceede5292e999c19f65be26fdf2849b65912eca4827cbaffc3867aaa8db32b"),
            ),
            (
                "/../a",
                Some("sha256:6a50dc8584134c7de537c0052ff6d236bf874355e050c90523e0c5ff2a543a28"),
            ),
            (
                "a/../../b",
                Some("sha256:95cd90691029e024c503c2e3ab5ff7a0942db2acc0d158eefb2ffdc75fd45604"),
            ),
            (
                "/",
                Some("sha256:8a5edab282632443219e051e4ade2d1d5bbc671c781051bf1437897cbdfea0f1"),
            ),
            (
                "/a/b/../../..",
                Some("sha256:8a5edab282632443219e051e4ade2d1d5bbc671c781051bf1437897cbdfea0f1"),
            ),
            (
                "relative/x/",
                Some("sha256:a50eb0de0ae3edcf4ae9c5ee14f59e5e6a4c62855c652d3d0d24360b62fe6d35"),
            ),
            ("  ", None),
        ] {
            assert_eq!(numbat_path_hash(path).as_deref(), expected, "{path:?}");
        }
    }

    #[test]
    fn only_enrolled_repositories_are_matched_under_both_spellings() {
        let temp = tempfile::tempdir().unwrap();
        let real = temp.path().join("real-repo");
        std::fs::create_dir(&real).unwrap();
        let link = temp.path().join("linked-repo");
        #[cfg(unix)]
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
        let id = |path: &str| hashes.get(&numbat_path_hash(path).unwrap()).cloned();
        assert_eq!(
            id(&link).as_deref(),
            Some("11111111-1111-4111-8111-111111111111")
        );
        #[cfg(unix)]
        assert_eq!(
            id(&std::fs::canonicalize(&real).unwrap().to_string_lossy()).as_deref(),
            Some("11111111-1111-4111-8111-111111111111")
        );
        assert_eq!(id("/work/other"), None, "not enrolled");
        assert!(enrolled_path_hashes(&folders, &HashMap::new()).is_empty());
    }
}
