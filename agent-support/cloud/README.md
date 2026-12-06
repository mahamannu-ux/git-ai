# Git AI in cloud agents (TrackAI)

Files a customer commits to a repository so that cloud agents run Git AI.
Outside the named cloud agent, every file here does nothing.

| Route | Copy into the repository |
|---|---|
| Claude Code on the web | `claude-web/.claude/settings.json` → `.claude/settings.json` (merge with existing hooks); `trackai-cloud.sh` → `.claude/hooks/trackai-cloud.sh` (keep it executable) |
| Cursor cloud agents | `cursor-background/.cursor/hooks.json`, `cursor-background/.cursor/environment.json` → `.cursor/`; `trackai-cloud.sh` → `.cursor/trackai-cloud.sh` |
| Codex Cloud | `trackai-cloud.sh` → `.codex/trackai-cloud.sh`; paste the line in `codex-cloud/setup.sh` at the end of the Codex environment's setup script |
| Other cloud runners | `trackai-cloud.sh` anywhere in the repository; see [Other cloud runners](#other-cloud-runners) |

## Before committing: pin the release

Fill in the three values at the top of `trackai-cloud.sh` from the Git AI release you
deploy: `GIT_AI_TAG`, `INSTALLER_URL` (that release's `install.sh`) and
`INSTALLER_SHA256` (its SHA-256). The script refuses to install while any value is
unpinned, or when the downloaded installer does not match the SHA-256. The installer
then checks the binary's own checksum.

## What runs

| When | Claude Code on the web | Cursor cloud agents |
|---|---|---|
| Session start | `SessionStart` hook installs Git AI once (only when `CLAUDE_CODE_REMOTE=true`) | `environment.json` install step (only when `HOSTNAME=cursor` and `CURSOR_AGENT=1`) |
| Each edit | the hooks `git-ai install` writes for Claude Code | `preToolUse` / `postToolUse` → `git-ai checkpoint cursor-background` |
| Turn end | `Stop` hook: `git-ai await --timeout 10` | `stop` hook: transcript catch-up, then `git-ai await --timeout 10` |

Checkpoints from these runners carry `host_surface` `claude-web` or `cursor-agent`.

## Codex Cloud and other runners: whole-commit fill

These runners fire no checkpoints. When Git AI sees the runner's environment
(`CODEX_INTERNAL_ORIGINATOR_OVERRIDE=codex_web_agent` for Codex Cloud,
`GIT_AI_CLOUD_AGENT=1` for others), each commit's lines that have no attribution are
attributed to the agent (`codex-cloud` or `git-ai-cloud-agent`, model `unknown`).
Lines from earlier commits, and lines with a human or AI checkpoint, keep their own
attribution. No prompts, tools or tokens are recorded.

Limits:

- Lines a setup script or formatter writes in the runner and the agent commits are
  attributed to the agent too (W58 over-attribution).
- Git AI's background process reads the runner's environment when it starts, so the
  variable must already be set when the script installs Git AI.
- Codex Cloud: whether the setup step already has `CODEX_INTERNAL_ORIGINATOR_OVERRIDE`,
  and whether the commit Codex puts in its pull request is the runner's commit (and so
  keeps its note), are lab checks.

### Other cloud runners

```bash
export GIT_AI_CLOUD_AGENT=1   # in the runner's environment, for the whole job
bash path/to/trackai-cloud.sh git-ai-cloud-agent
```

If the runner drives an agent that has Git AI hooks (for example Claude Code), that
agent's own checkpoints apply as on a laptop; only lines without any are filled.

## Credential

Not set up yet. Delivery to TrackAI from a cloud runner needs a cloud-runner key
(pending Task4 and Task20). Until then Git AI records attribution in git notes only.
Never commit a key to these files.
