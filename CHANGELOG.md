# Changelog

All notable changes to this plugin are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2027-01-02

### Fixed
- `sdlc-gate`: a finding in `.sdlc/findings/sdlc.json` that is not core's own (its id does not start with `CORE-F-`) counts and can block like any other finding. Before, the file name alone kept it from blocking. The gate also warns about it.
- `/sdlc:gate`: a job that calls `sdlc-guardrails` counts for the controls it enforces. The scanners run inside the called workflow, so the instructions to look for them in the application's own files led to "no CI job runs gitleaks".
- `scripts/check_vendored.py` tries again after a network or server error.

### Changed
- `sdlc-findings`: the ID of a planted instruction contains the text of its line, not the line number (sdlc-hub decision D23), so the owner's mark on it survives when the text moves. Every core ID changes once: the next `/sdlc:status` or `/sdlc:gate` marks an old open finding as `fixed` and adds it again.

### Added
- Catalog: the controls ARCH-001 to ARCH-005 for requirements, architecture, decision records and the threat model. `/sdlc:gate` settles them with `architect-check` when the plugin `architect` is enabled; without it, the coverage auditor uses the manual checks. **Every gate from the requirements phase on now asks for these documents**, also in an app that has already passed that phase.
- Catalog: APPSEC-050 (every source file had a security review after its last change) and APPSEC-060 (every security requirement is met at a named place), from the level `standard` on. `/sdlc:gate` settles them with `appsec-check` when the plugin `appsec` is enabled.
- Catalog: TEST-010 (every functional and security requirement has a passing test that names it, or a recorded other check) and TEST-020 (coverage meets the targets of the test strategy, and no source file is left out), from the level `standard` on. `/sdlc:gate` settles them with `testing-check` when the plugin `testing` is enabled.
- Catalog: CICD-010 (the shared guardrails run on every pull request and nothing skips them) and CICD-020 (deployments use short-lived credentials and a documented environment), from the level `standard` on. `/sdlc:gate` settles them with `cicd-check` when the plugin `cicd` is enabled.
- `engines.claude-code` in `plugin.json`: Claude Code 2.1.334 or later.

## [0.1.0] - 2026-12-08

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
- `scripts/yaml_subset.py`: strict standard-library parser for the YAML subset of the `.sdlc` files and the catalog. It rejects anything outside the subset, and anything YAML 1.1 and 1.2 parsers read differently, with a line number.
- `scripts/applies_when.py`: parser, evaluator and profile-schema check for `applies_when` expressions (ADR-0003).
- `scripts/schema_check.py`: standard-library validator for exactly the JSON Schema keywords the vendored schemas use; it raises on any other keyword.
- `bin/sdlc-validate`: checks profile, state, exceptions and findings against the schemas, plus exception rules (90-day maximum, expiry, compensating controls); runs `check-jsonschema` when installed (control CORE-001).
- `bin/sdlc-controls`: in-scope, upcoming and not-applicable controls for the app's assurance level, `applies_when` and phase; CORE-005 at every gate.
- `catalog/catalog.json`, generated by `scripts/build_catalog.py` so the helpers read JSON only.
- CI: `catalog.json` must be current, and the YAML-subset parser must read the catalog, the test fixtures and 30,000 seeded random documents exactly as PyYAML 6.0.3 does (installed by hash, wheels only). A non-blocking step fuzzes with a new seed on every run.
- `bin/sdlc-detect`: proposes profile values (language, package manager, frameworks, databases, cloud, IaC tool, app type) with their evidence files, and lists Dockerfiles, compose files and CI systems. Safe on untrusted repositories: no symbolic links followed, bounded scan, only fixed names and ordinary paths reported.
- `bin/sdlc-gate`: deterministic gate verdict (`pass`, `fail`, `incomplete`) and a status per control, from findings, risk exceptions, controls and the assurance policy. It checks CORE-001, CORE-002 and CORE-005 itself, fails CORE-006 when `.claude/settings.json` is missing, and never accepts a finding of the gate's own controls (controls CORE-002 and CORE-005).
- `scripts/risk_exceptions.py`: the risk-exception rules, shared by `sdlc-validate` and `sdlc-gate`.
- Skills (`user-invocable: false`, preloaded by the subagents):
  - `control-catalog`, with manual checks per control and read-only `gh` checks;
  - `app-profiling`, with the profile field reference;
  - `docs-structure`, with templates and project settings;
  - `risk-acceptance`.
- Subagents `sdlc-conductor` (recommends the next step) and `coverage-auditor` (judges unverified controls and reports planted instructions). Both are read-only, on `sonnet`.
- Commands:
  - `/sdlc:init`, `/sdlc:status` and `/sdlc:gate <phase>` run only when the owner types them;
  - `/sdlc:next` writes nothing;
  - pre-approved tools are limited to reading and the `sdlc-*` helpers, so every write and every `gh` call goes through the permission prompt.
- `scripts/tests/test_components.py`: frontmatter, section order, read-only tools, helper names, control IDs, links, and the YAML and JSON examples checked against the schemas and gate rules.
- `bin/sdlc-findings`: writes core's own findings to `.sdlc/findings/sdlc.json` (failed CORE controls and planted instructions) with stable fingerprint IDs and fixed severities. It never deletes a finding, marks a finding `fixed` only when its control was checked or its file scanned again, keeps the owner's `accepted-risk` and `false-positive` marks, refuses secret-like text and unusual paths, and writes atomically.
- `/sdlc:status` and `/sdlc:gate` record core findings through `sdlc-findings` and pre-approve `Bash(sdlc-findings *)`. The coverage auditor checks every Markdown file directly under `docs/sdlc/` and returns its planted-instruction results with the list of files it checked.
- `sdlc-findings --request '<JSON>'`: the input as one argument, with the same size limit and checks as standard input, which still works.
- `sdlc-detect` reports `repository.git` (`root`, `subfolder` or `none`) from existence checks of `.git`, without running git and without printing parent paths.
- Evals (`evals/`, spec §9) for `claude plugin eval`: true positive, clean sample, prompt injection, out of scope, no profile, planted secret and init end to end. Each case builds its repository with a scaffold script and is tagged `strict` (3 of 3 runs) or `lenient` (2 of 3).
- `scripts/tests/test_evals.py`: checks the case and grader files, and runs every scaffold against `sdlc-validate` and `sdlc-gate`, without a model.

### Changed
- `sdlc-gate` leaves `.sdlc/findings/sdlc.json` out of the blocking findings and reports its open findings in `findings.core_open`, so a control's own earlier failure never keeps it failing. An exception that targets one of those findings accepts nothing: it gets a warning, or is invalid (CORE-005 fails) when the finding belongs to one of the gate's own controls.
- `scripts/check_catalog.py` reads the catalog with the YAML-subset parser (the regular expression missed quoted IDs), validates it against the catalog schema and checks every `applies_when` against the profile schema.
- CI pins the zizmor version (1.33.1) instead of using the action's default `latest`.
- `sdlc-validate` also rejects a risk exception approved after today, and one that targets the gate's own controls (CORE-001, CORE-002, CORE-005).
- Catalog: `sdlc-gate` is listed as a verifier of CORE-001, CORE-004 and CORE-006. CORE-006 no longer names `sdlc-validate`, which does not check settings.
- `plugin.json` declares the hosts the commands reach: `github.com` (hub pin) and `api.github.com` (read-only `gh` checks).
- Found by the first `claude plugin eval` run:
  - `/sdlc:gate` and `/sdlc:status` pass the `sdlc-findings` input as `--request '<JSON>'` on one line instead of a heredoc. A heredoc never matches a prefix rule such as `Bash(sdlc-findings *)`, so a non-interactive run denied it and the findings were never written.
  - `/sdlc:init` checks that it runs from a repository root through `sdlc-detect` (`repository.git`) instead of `git rev-parse`, and no longer pre-approves `git rev-parse`. On macOS, `git` is an `xcrun` shim that fails in a sandbox without a writable cache folder.
  - The helper note is now "Running helpers": each helper call is a command of its own, with nothing chained (`;`, `&&`, `||`, `|`, `echo $?`), because every part of a chained command needs its own permission.
  - `/sdlc:gate` describes a planted instruction only in its own words, with file and line, and never quotes it in full.
  - When Claude Code refuses to write `.claude/settings.json`, `/sdlc:init` tries no other way and gives the owner the full file as a JSON block, noting that CORE-006 fails until it exists. Claude Code lets only a person approve changes to its own settings, so a run that cannot ask refuses them.
  - `session-context` ends with a routing sentence: domain work such as a code review belongs to its domain plugin; when that plugin is not installed, Claude says so first and records no findings for that domain.
- Commands, subagents and skills that run a helper fall back to its full path, `${CLAUDE_PLUGIN_ROOT}/bin/<helper>`, when the shell answers `command not found`, because `claude plugin eval` runs do not put the plugin's `bin/` on `PATH`. Never from another folder, such as a `bin/` in the project; a helper's own exit code stays a result, and they stop only when the full path is missing too. Pre-approved tools still name only the bare helpers, so a full-path call goes through the permission prompt. `scripts/tests/test_components.py` checks that every command, subagent and skill that names a helper carries the same note, and that `${CLAUDE_PLUGIN_ROOT}` appears only in files where Claude Code fills it in.

### Removed
- Template examples (example reviewer, checklist skill, review command, SARIF converter and its tests) and the template's `TEMPLATE-CHECKLIST.md`.

[Unreleased]: https://github.com/Secure-SDLC-Agents/sdlc-core/compare/sdlc--v0.2.0...HEAD
[0.2.0]: https://github.com/Secure-SDLC-Agents/sdlc-core/releases/tag/sdlc--v0.2.0
[0.1.0]: https://github.com/Secure-SDLC-Agents/sdlc-core/releases/tag/sdlc--v0.1.0
