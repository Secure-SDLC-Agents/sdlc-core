# New agent checklist

Work through this list in a new repository created from the template, then delete this file in the same PR.

`sdlc-core` works through it over several PRs (scaffold and catalog, hooks, helpers, skills and subagents, evals); the last one before `v0.1.0` deletes this file. Example files were removed in the first PR; an unticked item means its real replacement is still to come.

## Before you start
- [x] The agent's spec is approved in `sdlc-hub/docs/specs/<domain>.md`.
- [x] The plugin name is final (renaming later breaks every app's `enabledPlugins` key).

## Rename
- [x] `.claude-plugin/plugin.json`: `name`, `displayName`, `description`, `homepage`, `repository` (point to the new repository), `keywords`.
- [x] `agents/example-reviewer.md` → `agents/<role>.md`; update `name`, `description`, `tools`, `model`.
- [x] `skills/example-checklist/` → `skills/<topic>/`; update `name` and `description`.
- [x] `commands/review.md`: adjust or replace; commands are invoked as `/<plugin>:<file name>`.
- [ ] `bin/example-findings` → `bin/<plugin>-findings`; update references in agents and commands.
- [x] `.sdlc/findings/example.json` and `docs/sdlc/reports/example/` paths → the plugin name.
- [x] `.github/CODEOWNERS`: real owners.
- [x] `README.md`: title, purpose, commands, examples.

## Fill in
- [x] Replace the example controls in `skills/*/SKILL.md`, `skills/*/references/controls.md` and `docs/CONTROLS.md` with the spec's control IDs.
- [ ] Add the domain's scanner wrappers under `scripts/` with unit tests, exposed through `bin/`.
- [x] Replace `evals/example-review/` with the five required cases (agent design standard §9). `sdlc-core` has the seven cases of its spec.
- [x] Vendor any further schemas the plugin uses and update `schemas/SOURCE`.

## Verify
- [x] `claude plugin validate --strict .`
- [x] `python3 -m unittest discover -s scripts/tests -v`
- [ ] `claude plugin eval` meets the spec's thresholds (commands in the README's Evals section).
- [x] Repository ruleset applied: PR required, required checks, no force push.
- [ ] Delete `TEMPLATE-CHECKLIST.md`.
