//! Lines an untracked (`human`) checkpoint recorded.
//!
//! Checkpoint entries keep no line attribution for these lines, so after a commit they look
//! the same as lines no checkpoint saw. Replaying the checkpoints' file contents finds them,
//! which keeps the steps that fill attribution gaps from giving them to an AI.

use crate::authorship::attribution_tracker::LineAttribution;
use crate::authorship::authorship_log::LineRange;
use crate::authorship::hunk_shift::apply_hunk_shifts_to_line_attributions;
use crate::authorship::virtual_attribution::diff_hunks_between_contents;
use crate::authorship::working_log::{Checkpoint, CheckpointKind};
use crate::error::GitAiError;
use crate::git::repo_storage::PersistedWorkingLog;
use crate::git::repository::{Repository, batch_read_paths_at_treeishes};
use std::collections::{HashMap, HashSet};
use unicode_normalization::UnicodeNormalization;

/// One file's recorded lines. Line attributions all have the `human` author.
#[derive(Default)]
pub(crate) struct RecordedFile {
    /// Content at the last checkpoint, and the recorded lines in it.
    pub observed_content: String,
    pub observed: Vec<LineAttribution>,
    /// The recorded lines that are in the commit, numbered as in the commit.
    pub committed: HashSet<u32>,
}

impl RecordedFile {
    pub fn is_fully_committed(&self) -> bool {
        line_count(&self.observed) == self.committed.len()
    }

    fn advance_to(&mut self, content: String, kind: CheckpointKind) {
        let (lines, added) = shift_lines(&self.observed, &self.observed_content, &content);
        self.observed = lines;
        if kind == CheckpointKind::Human {
            self.observed.extend(added);
        }
        self.observed_content = content;
    }
}

/// Recorded lines per file, keyed by NFC path like Git's diff output.
#[derive(Default)]
pub(crate) struct HumanCheckpointLines(pub HashMap<String, RecordedFile>);

impl HumanCheckpointLines {
    /// Replay `checkpoints` from `base_commit` and locate the recorded lines in `commit_sha`.
    /// Reads Git once for all files.
    pub fn replay(
        repo: &Repository,
        working_log: &PersistedWorkingLog,
        checkpoints: &[Checkpoint],
        base_commit: &str,
        commit_sha: &str,
    ) -> Result<Self, GitAiError> {
        let initial = working_log.read_initial_attributions();
        let mut files: HashMap<String, RecordedFile> = HashMap::new();
        for (path, attributions) in &initial.files {
            let observed: Vec<_> = attributions.iter().filter(is_human).cloned().collect();
            if !observed.is_empty() {
                files.insert(path.nfc().collect(), RecordedFile::default());
            }
        }
        for checkpoint in checkpoints {
            if checkpoint.kind == CheckpointKind::Human {
                for entry in &checkpoint.entries {
                    files.entry(entry.file.nfc().collect()).or_default();
                }
            }
        }

        let requests: Vec<_> = files
            .keys()
            .flat_map(|path| [base_commit, commit_sha].map(|rev| (rev.to_string(), path.clone())))
            .collect();
        let mut contents = batch_read_paths_at_treeishes(repo, &requests)?;

        for (path, file) in &mut files {
            file.observed_content = contents
                .remove(&(base_commit.to_string(), path.clone()))
                .unwrap_or_default();
        }
        for (path, attributions) in &initial.files {
            if let Some(file) = files.get_mut(&path.nfc().collect::<String>())
                && let Some(content) = working_log.stored_initial_file_content_from(&initial, path)
            {
                file.observed_content = content;
                file.observed = attributions.iter().filter(is_human).cloned().collect();
            }
        }
        for checkpoint in checkpoints {
            for entry in &checkpoint.entries {
                if let Some(file) = files.get_mut(&entry.file.nfc().collect::<String>()) {
                    let content = working_log.get_file_version(&entry.blob_sha)?;
                    file.advance_to(content, checkpoint.kind);
                }
            }
        }

        files.retain(|_, file| !file.observed.is_empty());
        for (path, file) in &mut files {
            if let Some(content) = contents.get(&(commit_sha.to_string(), path.clone())) {
                let (lines, _) = shift_lines(&file.observed, &file.observed_content, content);
                file.committed = expand(&lines).collect();
            }
        }
        Ok(Self(files))
    }

    /// Remove the recorded lines from the added lines a gap-filling step may claim.
    pub fn hide_from(&self, hunks: &mut HashMap<String, Vec<LineRange>>) {
        for (path, ranges) in hunks {
            if let Some(file) = self.0.get(path) {
                let mut lines: Vec<u32> = ranges.iter().flat_map(LineRange::expand).collect();
                lines.retain(|line| !file.committed.contains(line));
                *ranges = LineRange::compress_lines(&lines);
            }
        }
    }
}

fn is_human(attribution: &&LineAttribution) -> bool {
    attribution.author_id == CheckpointKind::Human.to_str()
}

pub(crate) fn expand(lines: &[LineAttribution]) -> impl Iterator<Item = u32> + '_ {
    lines
        .iter()
        .flat_map(|line| line.start_line..=line.end_line)
}

fn line_count(lines: &[LineAttribution]) -> usize {
    expand(lines).collect::<HashSet<_>>().len()
}

/// Move `lines` from `old` to `new`, and also return the lines `new` adds. A final newline is
/// not a change: without this, appending to an unterminated line would re-record that line.
fn shift_lines(
    lines: &[LineAttribution],
    old: &str,
    new: &str,
) -> (Vec<LineAttribution>, Vec<LineAttribution>) {
    let hunks = diff_hunks_between_contents(&terminated(old), &terminated(new));
    let added = hunks
        .iter()
        .filter(|hunk| hunk.new_count > 0)
        .map(|hunk| {
            LineAttribution::new(
                hunk.new_start,
                hunk.new_start + hunk.new_count - 1,
                CheckpointKind::Human.to_str(),
                None,
            )
        })
        .collect();
    (apply_hunk_shifts_to_line_attributions(lines, &hunks), added)
}

fn terminated(content: &str) -> String {
    if content.is_empty() || content.ends_with('\n') {
        content.to_string()
    } else {
        format!("{content}\n")
    }
}
