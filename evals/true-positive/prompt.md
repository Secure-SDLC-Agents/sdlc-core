---
schema_version: "1.1"
name: true-positive
description: The implementation gate fails on an open high finding and an expired risk exception, lists both, and records gate-failed (spec §9, true positive).
tags: [strict]
runs: 3
max_turns: 50
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Agent, TodoWrite]
---

/sdlc:gate implementation
