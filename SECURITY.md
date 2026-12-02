# Security policy

## Reporting a vulnerability

Please **do not** open a public issue. Report privately through GitHub: **Security → Report a vulnerability** on this repository (private vulnerability reporting).

Include what you found, how to reproduce it, and the impact you expect. We aim to acknowledge reports within 5 working days and to agree on a fix and disclosure date with you.

## Scope

In scope: this plugin's agents, skills, commands, hooks, scripts and CI, for example:

- a way to make an agent or hook run commands, read secrets or change files it should not;
- prompt-injection paths that bypass the plugin's guardrails;
- vulnerabilities in the helper scripts.

Out of scope: findings in third-party scanners the plugin calls (report those upstream) and issues that need an already-compromised machine.

## Supported versions

Only the latest released version receives fixes.
