# Changelog

All notable changes to this plugin are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Plugin skeleton: read-only reviewer agent, domain checklist skill, `review` command.
- `bin/example-findings`: converts SARIF 2.1.0 output to `sdlc-findings/v1` without copying code snippets.
- Vendored `findings.schema.json` from sdlc-hub.
- CI: manifest validation, script tests, secret scan, workflow lint and audit.
