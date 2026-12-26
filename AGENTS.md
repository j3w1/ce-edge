# AGENTS.md

Rules for agents working in `ce-edge`. `CLAUDE.md` is a relative symlink to this file; edit only `AGENTS.md`.

## What this repository is

`ce-edge` is a Linux edge gateway written in Python 3.11+ using only the Python standard library. Callers with restricted SSH keys publish expiring previews, manage public sites (nginx), and connect private hostnames (Tailscale TCP forwarding), with outside verification and automatic rollback on failure.

Read [README.md](README.md) for the architecture and setup and [CONTRACT.md](CONTRACT.md) for the wire protocol and JSON contract before changing behavior.

## Public repository

This repository is public. Never include private hostnames, addresses, credentials, enrolled callers, site data, internal paths, or other private details in files, commits, branch names, issues, or pull requests.

## Tests

Run all tests and checks on GitHub Actions (`.github/workflows/checks.yml`), not on a local host. The hosted scripts (`tests/hosted.sh`, `tests/restricted.sh`) create system accounts, install files, and write sudoers rules; they belong only in the disposable hosted runner.

## How this repository delivers

- Target branch: `main`.
- Make changes on a branch and open a pull request to `main`.
- Wait for hosted GitHub checks (`PR checks passed`) to pass.
- Complete an independent review before merge.
- Merge with squash into `main`, preserving the commit credit lines below in the squash commit message.

## Commit credit

Name only the agents that actually wrote part of the change, and keep those lines in the squash commit message on `main`:

- Claude: `Co-Authored-By: Claude <model> <noreply@anthropic.com>` (as currently used).
- Codex: `Co-authored-by: Codex <noreply@openai.com>`.
- Antigravity: `Assisted-by: Antigravity (<model>)` (for example `Assisted-by: Antigravity (Gemini 4 Neon)`), naming the model actually used and without an email address, so it cannot match a stranger's account.
