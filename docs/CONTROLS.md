# Controls in the sdlc-core catalog

`sdlc-core` keeps the control catalog for all SDLC Agents (`catalog/<domain>.yaml`, schema `sdlc-catalog/v1`). It owns the `CORE` controls. Until the domain plugins ship, it also hosts their baseline controls so that every gate in Phase 1 has something real to check; each domain plugin takes over its IDs when it is released.

`scripts/check_catalog.py` fails CI when this table and the catalog disagree.

| ID | Title | Phase | Level | Applies when | Verified by | Enforced in |
|---|---|---|---|---|---|---|
| CORE-001 | App profile exists, validates against the schema and is approved by the owner | inception | baseline | always | sdlc-validate, sdlc-gate, sdlc/coverage-auditor | review:gate |
| CORE-002 | Every completed phase has a gate report and a recorded human approval | inception | baseline | always | sdlc-gate | review:gate |
| CORE-003 | Default branch protected: changes only through pull requests, required checks, no force push or deletion | inception | baseline | always | gh (rulesets, read-only) | review:gate |
| CORE-004 | Security policy with a private vulnerability reporting channel | inception | baseline | always | sdlc-gate (SECURITY.md exists), gh (private vulnerability reporting) | review:gate |
| CORE-005 | Every accepted risk has an owner, an approver, compensating controls and an expiry within 90 days; none is expired | every gate | baseline | always | sdlc-gate | review:gate |
| CORE-006 | AI agent guardrails active: dangerous-command and secret hooks enabled, secret files denied in project settings | inception | baseline | always | sdlc-gate (settings file exists), sdlc/coverage-auditor | hooks |
| APPSEC-020 | No secrets in source code, history, images or CI logs | implementation | baseline | always | gitleaks | hook:secret-scan-on-write, ci:secrets |
| APPSEC-030 | Static analysis on every pull request with no open critical or high result | implementation | baseline | always | Semgrep | ci:sast |
| APPSEC-040 | Dependencies scanned on every pull request and kept up to date automatically | implementation | baseline | always | OSV-Scanner, package-manager audit | ci:sca |
| TEST-001 | Lint, type check and unit tests run and pass on every pull request | implementation | baseline | TypeScript or JavaScript | CI result | ci:node-quality |
| CICD-001 | Workflows hardened: actions pinned to commit SHAs, least-privilege token permissions, no unsafe triggers, workflows linted | build | baseline | always | actionlint, zizmor | ci:workflow-security |

Standard references for each control are in the catalog files.
