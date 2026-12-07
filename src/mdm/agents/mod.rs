mod amp;
mod antigravity;
mod claude_code;
mod cline;
mod codex;
mod cursor;
mod droid;
mod firebender;
mod gemini;
mod github_copilot;
mod jetbrains;
mod opencode;
mod pi;
#[cfg(windows)]
mod visual_studio;
mod vscode;
mod windsurf;

pub use amp::AmpInstaller;
pub use antigravity::AntigravityInstaller;
pub use claude_code::ClaudeCodeInstaller;
pub use cline::ClineInstaller;
pub use codex::CodexInstaller;
pub use cursor::CursorInstaller;
pub use droid::DroidInstaller;
pub use firebender::FirebenderInstaller;
pub use gemini::GeminiInstaller;
pub use github_copilot::GitHubCopilotInstaller;
pub use jetbrains::JetBrainsInstaller;
pub use opencode::OpenCodeInstaller;
pub use pi::PiInstaller;
#[cfg(windows)]
pub use visual_studio::VisualStudioInstaller;
pub use vscode::VSCodeInstaller;
pub use windsurf::WindsurfInstaller;

use super::hook_installer::HookInstaller;

/// Keep executable paths one shell argument, including homes with spaces.
/// These installers use cmd-style commands on Windows and POSIX shells on Unix.
pub(super) fn quoted_binary_path(path: &std::path::Path) -> String {
    let path = super::utils::normalize_windows_path_for_shell(path);
    if cfg!(windows) {
        if path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=@".contains(c))
        {
            path
        } else {
            format!("\"{path}\"")
        }
    } else {
        GitHubCopilotInstaller::shell_quote_path(&path)
    }
}

/// Get all available hook installers
pub fn get_all_installers() -> Vec<Box<dyn HookInstaller>> {
    let mut installers: Vec<Box<dyn HookInstaller>> = vec![
        Box::new(ClaudeCodeInstaller),
        Box::new(ClineInstaller),
        Box::new(CodexInstaller),
        Box::new(CursorInstaller),
        Box::new(VSCodeInstaller),
        Box::new(GitHubCopilotInstaller),
        Box::new(AmpInstaller),
        Box::new(AntigravityInstaller),
        Box::new(OpenCodeInstaller),
        Box::new(PiInstaller),
        Box::new(GeminiInstaller),
        Box::new(DroidInstaller),
        Box::new(FirebenderInstaller),
        Box::new(JetBrainsInstaller),
    ];

    #[cfg(windows)]
    installers.push(Box::new(VisualStudioInstaller));

    installers.push(Box::new(WindsurfInstaller));
    installers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task9f3_binary_paths_with_spaces_still_match_our_exact_hook() {
        for path in ["/opt/my tools/git-ai", r"C:\my tools\git-ai.exe"] {
            let command = format!(
                "{} checkpoint cursor --hook-input stdin",
                quoted_binary_path(std::path::Path::new(path))
            );
            assert!(crate::mdm::utils::is_git_ai_agent_checkpoint_command(
                &command, "cursor"
            ));
        }
    }
}
