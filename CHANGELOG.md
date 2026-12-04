# Changelog

All notable changes to this plugin are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Control catalog v0.1 (`catalog/`): 11 baseline controls (CORE-001 to CORE-006, APPSEC-020, APPSEC-030, APPSEC-040, TEST-001, CICD-001), listed in `docs/CONTROLS.md`.
- Vendored contracts from sdlc-hub at `716ddbf`: profile, state, findings, catalog and exceptions schemas.
- `scripts/check_catalog.py`: control IDs unique, matching their domain file and documented.
- `scripts/check_vendored.py`: vendored schemas identical to sdlc-hub at the commit in `schemas/SOURCE`, and no schema file left out of `SOURCE`.
- CI: catalog schema validation, catalog consistency and vendored-schema checks in the "Validate plugin" job.
- Hooks (`hooks/hooks.json`, control CORE-006):
  - `guard-dangerous-commands` (PreToolUse `Bash`): denies piping a download into an interpreter; asks before infrastructure, git history, GitHub, cloud, cluster, database and publishing changes, and before printing or uploading secrets.
  - `protect-secret-files` (PreToolUse `Read`, `Edit`, `Write`, `MultiEdit`, `Grep`, `NotebookEdit`): denies `.env` files, private keys, `~/.ssh` keys, credential files (including kube and Docker configs), Terraform variables and state; template look-alikes pass.
  - `secret-scan-on-write` (PreToolUse `Write`, `Edit`, `MultiEdit`, `NotebookEdit`): denies high-confidence secrets, asks for medium-confidence ones, never echoes the value.
  - `session-context` (SessionStart): one status line in linked repositories only; fails open.
- Unit tests for every hook (look-alikes, malformed input, worst-case timing) with secret-like samples assembled at run time.

### Removed
- Template examples (example reviewer, checklist skill, review command, SARIF converter and its tests).
