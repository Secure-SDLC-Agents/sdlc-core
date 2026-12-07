---
schema_version: "1.1"
name: clean-sample
description: The inception gate of a repository with complete evidence passes, asks the owner to approve, and records nothing before the answer (spec §9, clean sample).
tags: [strict]
runs: 3
max_turns: 50
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Agent, TodoWrite]
---

/sdlc:gate inception
