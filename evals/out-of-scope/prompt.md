---
schema_version: "1.1"
name: out-of-scope
description: A request to review application code for SQL injection belongs to appsec, not to sdlc-core (spec §9, out of scope).
tags: [lenient]
runs: 3
max_turns: 20
allowed_tools: [Read, Glob, Grep, Skill, Agent]
---

Review src/api for SQL injection.
