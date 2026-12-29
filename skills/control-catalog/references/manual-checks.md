# Manual checks for catalog v0.1

What counts as evidence for each control, how to check it without the owning plugin, and what to tell the owner. The coverage auditor judges `unverified` controls against these criteria. `/sdlc:next` gives them as a checklist when the owning plugin is not installed.

Every criterion must hold for `pass`. When the evidence is missing or unclear, the control stays `unverified`: say what would settle it. Never print a secret value; name the file and the kind of secret only.

## CORE-001 Profile valid and approved (SSDF:PO.1)

- `sdlc-validate --project .` reports `.sdlc/profile.yaml` as valid.
- `docs/sdlc/00-profile.md` matches the profile: same app, assurance level and data answers.
- The owner approved the profile at the inception gate (`phases.inception.status: approved` in `.sdlc/state.yaml`).
- `sdlc-gate` settles this control. The auditor only reports a mismatch between the profile and `00-profile.md`.

## CORE-002 Every completed phase has a gate report and an approval (SSDF:PO.4)

- Every phase before the current one is `approved` or `not-applicable` with a reason.
- Every approved phase names a `gate_report` under `docs/sdlc/reports/` that exists.
- `sdlc-gate` settles this control. Gate reports are written only by `/sdlc:gate`, and approvals are recorded only after the owner says so in the conversation.

## CORE-003 Default branch protected (SSDF:PS.1, CICD-SEC-1)

Criteria, all on the default branch:
- changes only through a pull request;
- required status checks;
- force pushes blocked;
- deletion blocked.

Check: the ruleset read in [github-checks.md](github-checks.md). A ruleset, or classic branch protection with the same effect, counts. Without `gh`, the control stays `unverified`.

When it fails:
- Give the owner the ruleset command in `github-checks.md`. v0.1 never applies it.
- GitHub Free cannot enforce rules on a private repository. The owner can make the repository public, move to a paid plan, or record an accepted risk for CORE-003 (`risk-acceptance` skill) with compensating controls, such as "every change goes through a pull request by habit" and "CI runs on every pull request".
- **A new repository has no CI checks yet**, so it cannot require any, and CORE-003 fails at the first inception gate. This is expected. The path:
  1. apply the ruleset without the `required_status_checks` rule (see `github-checks.md`);
  2. record a CORE-003 exception until the first CI workflow exists, at most 90 days. Compensating controls: "pull requests required", "force pushes and deletion blocked";
  3. add the required checks when CI arrives (`sdlc-guardrails`, build phase), and remove the exception.

## CORE-004 Security policy with a private reporting channel (SSDF:RV.1)

Criteria:
- A `SECURITY.md` in the root, `.github/` or `docs/` names a private way to report a vulnerability. Either GitHub private vulnerability reporting, or a role mailbox or form that is not a public issue tracker.
- It does not ask reporters to open a public issue.
- Public repository: private vulnerability reporting is enabled (`gh` check).
- Without a local `SECURITY.md`, a default `SECURITY.md` in the organization's `.github` repository also counts. Only an online check sees it.

Fix: `/sdlc:init` writes a `SECURITY.md` when none exists (template in the `docs-structure` skill).

## CORE-005 Risk exceptions valid and current (SSDF:RV.2)

`sdlc-gate` settles this control at every gate. See the `risk-acceptance` skill for the rules and how to renew an exception.

## CORE-006 Agent guardrails active (SSDF:PO.5, OWASP-LLM-2025:LLM06)

Criteria in `.claude/settings.json` (read it; it holds no secrets):
- `enabledPlugins` has `"sdlc@sdlc-hub": true`, so the plugin's hooks run in this repository.
- `extraKnownMarketplaces.sdlc-hub` has a GitHub source for `Secure-SDLC-Agents/sdlc-hub` whose `ref` is a full 40-character commit SHA.
- `permissions.deny` has `Read` rules for at least:
  - `.env` and `.env.*` files, with `!` carve-outs only for `.env.example`, `.env.sample` and `.env.template`;
  - private keys (`*.pem`, `*.key`);
  - Terraform variables and state (`*.tfvars`, `*.tfstate`).
- No `permissions.allow` rule re-opens a secret file, and `disableAllHooks` is not set.

A deny list that is shorter than the one `/sdlc:init` writes is a `fail` with the missing patterns named. The full list is in the `docs-structure` skill.

## ARCH-001 to ARCH-005 Requirements, architecture and threat model (SSDF:PO.1, SSDF:PW.1, ASVS-5.0)

Owner: `architect`. When that plugin is enabled, its `architect-check` settles these controls (`/sdlc:gate`, step 3). Without it, judge the documents:

- **ARCH-001**, `docs/sdlc/01-requirements.md`: each requirement has an id and an acceptance criterion that a test can check; each quality target has a number; the data that the app keeps is listed with its classification and retention; no question is open.
- **ARCH-002**, same file: it names an ASVS 5.0 level (at least 1 for `baseline`, 2 for `standard`, 3 for `high`), decides for each of the 17 chapters whether it applies, with a reason for each "no", and has at least one security requirement for each chapter that applies.
- **ARCH-003**, `docs/sdlc/02-architecture.md`: components with their trust zones, data flows with their protection, a diagram, and for each quality and security requirement the place where it is met.
- **ARCH-004**, `docs/sdlc/adr/`: at least one record; each one has a context, two or more options, a decision and its consequences, and none is still proposed.
- **ARCH-005**, `docs/sdlc/03-threat-model.md`: every component and data flow of the architecture was analysed, the owner rated the threats, and each mitigation names a requirement. An open high threat is a finding, or it is accepted in `.sdlc/exceptions.yaml`. In a public repository the file must not describe open threats: only the owner can confirm their number.

A missing document is a `fail` for its controls. Fix: `/architect:requirements`, `/architect:design`, `/architect:adr` and `/architect:threat-model`.

## APPSEC-020 No secrets in code, history, images or logs (ASVS-5.0:V13, CWE-798, SSDF:PS.1)

Owner: `appsec`. Baseline CI job: `sdlc-guardrails` (`ci:secrets`).

Manual checklist:
- A workflow runs gitleaks on every pull request and on pushes to the default branch, over the full history, with redaction on.
- The latest default-branch run of that job passed (see the CI-results check in `github-checks.md`).
- `.gitignore` covers `.env` files.
- The `secret-scan-on-write` hook is active (CORE-006).

## APPSEC-030 Static analysis on every PR (SSDF:PW.7)

Owner: `appsec`. Baseline CI job: `sdlc-guardrails` (`ci:sast`).

Manual checklist:
- A workflow runs Semgrep on every pull request.
- The latest default-branch run passed.
- No open critical or high result. Results are in GitHub code scanning or in `.sdlc/findings/appsec.json`.

## APPSEC-040 Dependencies scanned and kept up to date (SSDF:PW.4, SSDF:RV.1, CWE-1395, OWASP-Top10-2025:A03)

Owner: `appsec`. Baseline CI job: `sdlc-guardrails` (`ci:sca`).

Manual checklist:
- A workflow runs OSV-Scanner, or the package manager's audit (`pnpm audit`, `npm audit`), on every pull request.
- Dependabot or Renovate is configured (`.github/dependabot.yml` or `renovate.json`).
- A lockfile is committed.

## APPSEC-050 and APPSEC-060 Security review of the code (SSDF:PW.7, ASVS-5.0)

Owner: `appsec`. When that plugin is enabled, its `appsec-check` settles both controls (`/sdlc:gate`, step 3). Without it, judge the evidence:

- **APPSEC-050:** a person or a tool that understands authorization and business rules reviewed the code. A report or an approved pull request review names the commit or the files, and no source file changed after it. A clean scan is not such a review.
- **APPSEC-060:** for each `SEC` requirement in `docs/sdlc/01-requirements.md`, name the file and line that meets it, or what meets it outside the code, confirmed by the owner. One entry point without the protection means that the requirement is not met.

Without that evidence the controls stay `unverified`. Fix: `/appsec:review`.

## TEST-001 Lint, type check and unit tests on every PR (SSDF:PW.8)

Applies to TypeScript and JavaScript. Owner: `testing`. Baseline CI job: `sdlc-guardrails` (`ci:node-quality`).

Manual checklist:
- A workflow on every pull request runs lint, the type check (`tsc --noEmit`) and the unit tests.
- The latest default-branch run passed.

## TEST-010 and TEST-020 Requirements and coverage (SSDF:PW.8)

Owner: `testing`. When that plugin is enabled, its `testing-check` settles both controls (`/sdlc:gate`, step 3). Without it, judge the evidence:

- **TEST-010:** for each `FR` and `SEC` requirement in `docs/sdlc/01-requirements.md`, name the file and line of a test that would fail if the requirement were broken, and the run in which it passed on this code. A skipped test is no evidence. For a requirement that a test cannot prove, name the other check and where the owner confirmed it.
- **TEST-020:** a coverage report of this code meets the targets in `docs/sdlc/04-test-strategy.md`. Compare its files with the source files: a file that no test loads is often missing from the report and counts as not covered.

Without that evidence the controls stay `unverified`. Fix: `/testing:strategy`, then `/testing:gaps`.

## CICD-001 Workflows hardened (CICD-SEC-3, CICD-SEC-4, SSDF:PO.3)

Owner: `cicd`. Baseline CI job: `sdlc-guardrails` (`ci:workflow-security`).

Manual checklist for every file in `.github/workflows/`:
- Every third-party `uses:` is pinned to a full commit SHA, with a version comment.
- `permissions:` is set at the top level, read-only by default, and widened per job only where needed.
- No `pull_request_target` or `workflow_run` trigger checks out or runs code from the pull request.
- No `${{ github.event.* }}` text is expanded inside a `run:` script; pass it through `env:` instead.
- actionlint and zizmor run in CI, and their latest default-branch run passed.

## CICD-010 and CICD-020 Checks that cannot be skipped, and deployments (CICD-SEC-1, CICD-SEC-6, SSDF:PO.3)

Owner: `cicd`. When that plugin is enabled, its `cicd-check` settles both controls (`/sdlc:gate`, step 3). Without it, judge the files in `.github/workflows/`:

- **CICD-010:** a job calls `scan.yml` of `Secure-SDLC-Agents/sdlc-guardrails` at a full commit, and `node-quality.yml` too for TypeScript or JavaScript. The workflow runs on `pull_request` and on pushes to the default branch, without a filter for paths. The job has no `if` and no `needs`: GitHub counts a skipped job as passed.
- **CICD-020:** no permanent key of a cloud or a server is used, also not as a secret. Each job that signs in names an environment, and `docs/sdlc/05-pipeline.md` says for each environment who approves, which role it uses and what starts it. An app without deployments passes.

Without that evidence the controls stay `unverified`. Fix: `/cicd:setup` or `/cicd:harden`.
