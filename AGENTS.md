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

A commit names the agents that really wrote part of it. Claude: `Co-Authored-By` with its `noreply@anthropic.com` address. Codex: `Co-authored-by: Codex <noreply@openai.com>`. Antigravity: `Assisted-by: Antigravity (<model>)`, without an address. Keep these lines in the squash text.
