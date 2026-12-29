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
| ARCH-001 | Every requirement has an id and an acceptance criterion, and every quality target can be measured | requirements | baseline | always | architect-check | review:gate |
| ARCH-002 | Security requirements cover every ASVS 5.0 chapter that applies, at the level that fits the app | requirements | baseline | always | architect-check, architect/design-reviewer | review:gate |
| ARCH-003 | The architecture shows components, data flows and trust boundaries, and where each quality and security requirement is met | design | baseline | always | architect-check, architect/design-reviewer | review:gate |
| ARCH-004 | Significant decisions are recorded with their options and consequences | design | standard | always | architect-check | review:gate |
| ARCH-005 | A threat model covers every data flow; every high threat is mitigated or accepted | design | baseline | always | architect-check, sdlc-gate, architect/design-reviewer | review:gate |
| APPSEC-020 | No secrets in source code, history, images or CI logs | implementation | baseline | always | gitleaks | hook:secret-scan-on-write, ci:secrets |
| APPSEC-030 | Static analysis on every pull request with no open critical or high result | implementation | baseline | always | Semgrep | ci:sast |
| APPSEC-040 | Dependencies scanned on every pull request and kept up to date automatically | implementation | baseline | always | OSV-Scanner, package-manager audit | ci:sca |
| APPSEC-050 | Every source file had a security review after its last change | implementation | standard | always | appsec-check | review:gate |
| APPSEC-060 | Every security requirement is met in the code, at a named place | implementation | standard | always | appsec-check, appsec/appsec-reviewer | review:gate |
| TEST-001 | Lint, type check and unit tests run and pass on every pull request | implementation | baseline | TypeScript or JavaScript | CI result | ci:node-quality |
| TEST-010 | Every functional and security requirement has a passing test that names it, or a recorded other check | implementation | standard | always | testing-check, testing/test-reviewer | review:gate |
| TEST-020 | Test coverage meets the targets of the test strategy, and no source file is left out | implementation | standard | always | testing-check | review:gate |
| CICD-001 | Workflows hardened: actions pinned to commit SHAs, least-privilege token permissions, no unsafe triggers, workflows linted | build | baseline | always | actionlint, zizmor | ci:workflow-security |
| CICD-010 | The shared guardrails run on every pull request and on the default branch, at a release commit, and nothing skips them | build | standard | always | cicd-check | review:gate |
| CICD-020 | Deployments use short-lived credentials and an environment whose approval is documented | build | standard | always | cicd-check, cicd/pipeline-reviewer | review:gate |

Standard references for each control are in the catalog files.
