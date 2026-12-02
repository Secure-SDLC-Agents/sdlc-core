---
name: example-checklist
description: This skill should be used when reviewing, building or fixing work in the example domain of an application linked to SDLC Agents, or when someone asks which example controls apply, how to check them or how to fix a finding. It lists the controls this plugin owns, with standard references, checks and fixes.
---

# Example domain checklist

Replace this file with the domain's real checklist. Keep it short: decision rules and checks. Put long explanations and stack-specific examples in `references/` and load them only when needed.

## How to use

1. Read `.sdlc/profile.yaml`. Each control applies only when its `applies_when` matches the profile and its level is at or below the profile's `assurance_level`.
2. For each applicable control: run the check, record a finding when it fails, and cite the control ID.
3. Load `references/controls.md` for the full check and fix guidance of a control.

## Controls (summary)

| ID | Control | Level | Applies when | Check |
|---|---|---|---|---|
| EXAMPLE-001 | Replace with a real control | baseline | always | tool or manual check |
| EXAMPLE-002 | Replace with a real control | standard | `exposure == "internet"` | tool or manual check |

## Rules

- Write guidance in our own words; cite standard IDs (for example `ASVS-5.0:V8`) instead of copying text.
- Golden-path examples first: TypeScript/Node, PostgreSQL, Docker, GitHub Actions, AWS, Terraform.
