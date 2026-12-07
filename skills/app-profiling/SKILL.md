---
name: app-profiling
description: This skill should be used when building or changing an application's SDLC profile (.sdlc/profile.yaml), for example during /sdlc:init, or when the owner asks "profile this app", "which assurance level should we use", "is this app baseline or standard", "what does pii switch on", or "update the profile". It covers stack detection, the interview, choosing the assurance level and what each answer switches on.
user-invocable: false
---

# App profiling

The profile (`sdlc-profile/v1`) decides which controls apply and which findings block a gate. The owner approves it at the inception gate (CORE-001, SSDF:PO.1), so every value must come from detection the owner confirmed or from the owner's own answer. Never guess a value; ask.

## Steps

1. **Detect.** Run `sdlc-detect --project .`, unless `/sdlc:init` already ran it; then use that JSON.
   - `profile`: proposed values.
   - `evidence`: the files behind each value, keyed like `stack.language`.
   - `alternatives`: candidates when signals disagree.
   - `docker` and `ci`: what was found.
   - `warnings`: what could not be decided.
   - `repository.git`: `root`, `subfolder` or `none`; `/sdlc:init` uses it to check that it runs from a repository root.
   - Show each proposed value with its evidence. Ask the owner to confirm it or pick an alternative.
2. **Visibility.** If `gh` is installed, read the visibility with `gh repo view --json visibility --jq .visibility`. Otherwise ask the owner.
3. **Interview.** Ask only what detection cannot settle, in small groups, in the owner's explanation language. The questions are in [references/profile-fields.md](references/profile-fields.md):
   - app name, description and type;
   - hosting and environments;
   - exposure;
   - data;
   - AI use;
   - compliance;
   - languages.
4. **Assurance level.** Propose a level with the rules below and the reason in one sentence. The owner decides.
5. **Show the result.** Show the full `profile.yaml` and the controls it switches on before anything is written.
   - Run `sdlc-controls --project .` after writing, so the owner sees the real scope.
   - `sdlc-validate --project .` must report the profile as valid.

**Running helpers.** Run each helper as a command of its own, with nothing chained before or after it: no `;`, `&&`, `||` or `|`, and no `echo $?`. Every part of a chained command needs its own permission, and the tool result already shows a non-zero exit code. If a helper answers `command not found`, the plugin's `bin/` folder is not on `PATH` (as in `claude plugin eval` runs). Then run the same command through the helper's full path, which is always `${CLAUDE_PLUGIN_ROOT}/bin/<helper>`, for example `${CLAUDE_PLUGIN_ROOT}/bin/sdlc-validate --project .`, and use that form for every later helper call. Never run a helper from another folder, such as a `bin/` inside the project. Quote the path if it contains a space or another character the shell treats specially. A helper's own exit codes are results: handle them as described here. Only if the full path also answers `command not found` or `No such file or directory`, report that and stop. Never search for a helper or run another program in its place.

## Choosing the assurance level

The levels follow OWASP ASVS 5.0 levels 1, 2 and 3. Take the highest level that any answer calls for:

| Level | When |
|---|---|
| `baseline` | Internal tools and prototypes: `exposure: internal`, data classification `public` or `internal`, no personal, payment or health data |
| `standard` | The default for real applications: internet-exposed, or any personal data (`data.pii`), or `confidential` data |
| `high` | `data.payments` or `data.health`, `restricted` data, `pci-dss` or `hipaa` in `compliance`, or an LLM that takes agentic actions on personal or confidential data |

The owner may choose a higher level at any time. If the owner chooses a lower level than the table suggests:
- record their reason in `docs/sdlc/00-profile.md`;
- tell them which findings would no longer block a gate.

## What the answers switch on (catalog v0.1)

| Answer | Effect |
|---|---|
| `assurance_level` | Blocking severities (`control-catalog` skill), and the controls whose `level` it reaches |
| `repository.visibility: public` | Committed reports keep only counts and control status (safety rule 8). CORE-004 also needs GitHub private vulnerability reporting |
| `stack.language` `typescript` or `javascript` | TEST-001 applies |
| `exposure`, `data.*`, `ai.*`, `compliance`, `hosting.*` | Read by the `applies_when` of later plugins' controls, for example AI security controls when `ai.uses_llm` is true |
| `communication.*` | Language of committed artifacts and of explanations to the owner |

## Rules

- `app.name`: lowercase letters, digits and hyphens, at most 63 characters, starting with a letter or digit. Suggest the repository name.
- Write nothing personal into the profile: no names, emails, hostnames, account IDs or IP addresses. Repositories may be public.
- Keep YAML in the subset the helpers read (the `docs-structure` skill has the template):
  - quote any value that YAML could read as something else (`"yes"`, `"on"`, `"1.10"`);
  - write dates as `2026-12-06`.
- After the inception gate is approved, a profile change is a new decision. Show the diff, and tell the owner which controls change scope. The owner approves the change, and the next gate report records it.
