---
description: Review the example domain of this app and write a findings report
argument-hint: "[path | git range]  (default: changes since the default branch)"
allowed-tools: Read, Glob, Grep, Bash, Write, Agent
---

Review the example domain for: $ARGUMENTS

1. Check that `.sdlc/profile.yaml` exists. If not, stop and tell the user to run `/sdlc:init` first.
2. Delegate the review to the `example-reviewer` agent with the scope above.
3. Save its findings to `.sdlc/findings/example.json` (this folder is git-ignored).
4. Write a short report to `docs/sdlc/reports/example/<YYYY-MM-DD>-review.md`. If the profile says `repository.visibility: public`, the report contains only counts per severity and control status.
5. Show the user the summary table and the next recommended step. Do not fix anything unless the user asks.
