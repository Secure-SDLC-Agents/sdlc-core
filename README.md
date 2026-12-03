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

## Layout

```text
.claude-plugin/plugin.json      manifest (plugin name: sdlc)
catalog/<domain>.yaml           control catalog for all SDLC Agents (sdlc-catalog/v1)
schemas/                        contracts vendored from sdlc-hub + SOURCE (hub commit)
scripts/                        Python 3.9+ standard-library helpers and their unittest suite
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
python3 -m unittest discover -s scripts/tests -v                         # helper scripts
```

## Release

1. Merge the change through a PR, with Conventional Commit messages and an updated `CHANGELOG.md` and `version` in `plugin.json`.
2. Tag the merged commit: `claude plugin tag --push` (creates `sdlc--v<version>`).
3. Open a PR in `sdlc-hub` that moves the marketplace entry to the new tag and commit SHA.

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
