# Fixture notice

`agents-all.json` is the output of `numbat agents --all --format json` from
Numbat commit `20a5a52`, built and run on a developer Mac on 2026-10-20.
Numbat is licensed under Apache-2.0. The home path was redacted to `~`.
The fixture contains no transcript, prompt, response, or secret content.

`cursor-no-history.ndjson` (the `--output-file` record) and
`cursor-no-history.stderr.ndjson` (stderr) are the output of the installed
`numbat v0.2.0-trackai.1` (commit `20a5a52`) for
`numbat scan --agent cursor --emit findings --rules-dir <placeholder> --output file`
with `HOME` set to a temporary folder holding an empty `.cursor/projects`, run on
2026-11-30 (exit code 1). The host name, user name and uid were redacted.

`codex-no-root.ndjson` and `codex-no-root.stderr.ndjson` are the same command for
`--agent codex` with an empty temporary `HOME` (no `.codex` folder at all), run on
2026-11-30 (exit code 1). The host name, user name, uid and home path were redacted.
