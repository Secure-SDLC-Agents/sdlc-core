# sdlc-core

The orchestrator of **SDLC Agents** (Claude Code plugin `sdlc`). It links an application to the platform, keeps the application's lifecycle state, decides at each phase gate whether the evidence is good enough, and stops risky agent actions with deterministic hooks. Domain work (architecture, application security, testing, pipelines, infrastructure …) belongs to the domain plugins; `sdlc-core` knows which controls apply, which agent owns them and whether they are met.

> **Status: v0.1 in development** (Phase 1). Not released yet. The approved spec is [sdlc-hub/docs/specs/sdlc-core.md](https://github.com/Secure-SDLC-Agents/sdlc-hub/blob/main/docs/specs/sdlc-core.md).

## What v0.1 will provide

| Component | Names |
|---|---|
| Commands | `/sdlc:init`, `/sdlc:status`, `/sdlc:next`, `/sdlc:gate <phase>` |
| Subagents (read-only) | `sdlc-conductor`, `coverage-auditor` |
| Hooks | `guard-dangerous-commands`, `protect-secret-files`, `secret-scan-on-write`, `session-context` |
| Helpers (`bin/`) | `sdlc-detect`, `sdlc-validate`, `sdlc-controls`, `sdlc-gate` |
| Control catalog | [`catalog/`](catalog/), listed in [docs/CONTROLS.md](docs/CONTROLS.md) |

## Hooks

The hooks run in every repository where the plugin is enabled, except `session-context`, which speaks only in a repository linked with `/sdlc:init`. They are defense in depth, not a sandbox: another command can still reach a protected file, so `/sdlc:init` also writes permission deny rules, and agents must not work around a block (safety rule 9).

| Hook | Event | Decision |
|---|---|---|
| `guard-dangerous-commands` | PreToolUse `Bash` | **deny** piping or substituting a download into an interpreter; **ask** for Terraform changes, force pushes, pushes to `main`/`master`, remote branch deletes, `git reset --hard`, GitHub merges, approvals, workflow runs, releases, repository settings, secrets and API writes, destructive AWS, Kubernetes, Helm and Docker commands, database drops, disk writes, package publishing, recursive deletes of `/` or home, and commands that print or upload secret files or print secret values |
| `protect-secret-files` | PreToolUse `Read`, `Edit`, `Write`, `MultiEdit`, `Grep`, `NotebookEdit` | **deny** `.env` files (not `.env.example`, `.env.sample`, `.env.template`), private keys and key stores, `~/.ssh` keys, credential files (including `~/.kube/config` and `~/.docker/config.json`), `*.tfvars` and `*.tfstate` |
| `secret-scan-on-write` | PreToolUse `Write`, `Edit`, `MultiEdit`, `NotebookEdit` | **deny** private key blocks and cloud or platform tokens; **ask** for a password or key assigned a literal, a URL with a password, or a JSON Web Token. Documentation placeholders pass |
| `session-context` | SessionStart | One line: app, assurance level, current phase, open critical and high findings, risk exceptions expired or expiring within 14 days |

Safety hooks fail closed (`ask` when the event cannot be read) and finish well under one second. Every pattern is bounded, so even minified or adversarial input is checked in linear time: a hook that ran into its timeout would let the action through. Writes over 1 MB and commands over 100 KB get `ask`. A reason names the file and the kind of secret, never its value.

## Layout

```text
.claude-plugin/plugin.json      manifest (plugin name: sdlc)
catalog/<domain>.yaml           control catalog for all SDLC Agents (sdlc-catalog/v1)
hooks/hooks.json                hook registration; hooks/*.py are the hook scripts (stdlib only)
schemas/                        contracts vendored from sdlc-hub + SOURCE (hub commit)
scripts/                        Python 3.9+ standard-library helpers; scripts/tests covers helpers and hooks
docs/CONTROLS.md                every control ID in the catalog
```

The rules behind this layout are in the hub's [agent design standard](https://github.com/Secure-SDLC-Agents/sdlc-hub/blob/main/docs/standards/agent-design-standard.md).

## Install (after the first release)

```text
/plugin marketplace add Secure-SDLC-Agents/sdlc-hub
/plugin install sdlc@sdlc-hub
```

Then run `/sdlc:init` inside an application repository.

## Develop and test locally

```bash
claude plugin validate --strict .                                        # manifest, agents, skills, commands
check-jsonschema --schemafile schemas/catalog.schema.json catalog/*.yaml  # catalog against its schema
python3 scripts/check_catalog.py                                         # IDs unique and documented
python3 scripts/check_vendored.py                                        # schemas match sdlc-hub
python3 -m unittest discover -s scripts/tests -v                         # helper scripts and hooks
```

To try the hooks in a real session, load the plugin from this folder in a throwaway repository:

```bash
claude --plugin-dir /path/to/sdlc-core
```

Test fixtures never contain a complete token or key: `scripts/tests/hook_support.py` assembles sample values from fragments at run time, so GitHub push protection and gitleaks stay quiet.

## Release

1. Merge the change through a PR, with Conventional Commit messages and an updated `CHANGELOG.md` and `version` in `plugin.json`.
2. Tag the merged commit: `claude plugin tag --push` (creates `sdlc--v<version>`).
3. Open a PR in `sdlc-hub` that moves the marketplace entry to the new tag and commit SHA.

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
