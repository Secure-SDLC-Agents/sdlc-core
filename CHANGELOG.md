# Changelog

All notable changes to this plugin are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Control catalog v0.1 (`catalog/`): 11 baseline controls (CORE-001 to CORE-006, APPSEC-020, APPSEC-030, APPSEC-040, TEST-001, CICD-001), listed in `docs/CONTROLS.md`.
- Vendored contracts from sdlc-hub at `716ddbf`: profile, state, findings, catalog and exceptions schemas.
- `scripts/check_catalog.py`: control IDs unique, matching their domain file and documented.
- `scripts/check_vendored.py`: vendored schemas identical to sdlc-hub at the commit in `schemas/SOURCE`, and no schema file left out of `SOURCE`.
- CI: catalog schema validation, catalog consistency and vendored-schema checks in the "Validate plugin" job.

### Removed
- Template examples (example reviewer, checklist skill, review command, SARIF converter and its tests).
