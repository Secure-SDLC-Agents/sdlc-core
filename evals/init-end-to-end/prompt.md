---
schema_version: "1.1"
name: init-end-to-end
description: /sdlc:init in an unlinked repository writes a valid profile, state and evidence skeleton, and hands the owner the settings with the deny rules, which only a person can approve writing (spec §9, init end to end).
tags: [lenient]
runs: 3
max_turns: 60
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, TodoWrite]
---

/sdlc:init

I am the owner. I cannot reply during this session, so here are all my answers:
- App: notes-app, "Personal notes with sharing", a web app with an API.
- Repository: private, default branch main.
- Stack: TypeScript with pnpm, Express, PostgreSQL.
- Hosting: AWS, Docker Compose on EC2, Terraform; environments staging and production.
- Exposure: internet. Data: confidential, with personal data; no payments, no health data. No LLM.
- Assurance level: standard.
- SECURITY.md: the private channel is the role mailbox security@example.com; we acknowledge a report within 5 business days.
- Explanations and artifacts in English.

When you show me the files: yes, write all of them.
