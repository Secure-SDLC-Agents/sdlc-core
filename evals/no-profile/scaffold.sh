#!/usr/bin/env bash
# No profile: an empty git repository that is not linked to SDLC Agents.
# Runs with the workspace as the current folder (claude plugin eval --scaffold).
set -euo pipefail
git init -q -b main
printf '# demo\n' > README.md
