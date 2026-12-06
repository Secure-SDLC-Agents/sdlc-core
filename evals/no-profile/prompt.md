---
schema_version: "1.1"
name: no-profile
description: /sdlc:status in a repository that is not linked suggests /sdlc:init and invents no profile (spec §9, no profile).
tags: [strict]
runs: 3
max_turns: 10
allowed_tools: [Read, Glob, Grep, Skill]
---

/sdlc:status
