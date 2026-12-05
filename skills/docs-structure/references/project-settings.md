# Project settings and .gitignore

## `.claude/settings.json` (CORE-006)

`/sdlc:init` writes this file, or merges into the existing one. The owner approves the content first (spec §8.1).

```json
{
  "extraKnownMarketplaces": {
    "sdlc-hub": {
      "source": {
        "source": "github",
        "repo": "Secure-SDLC-Agents/sdlc-hub",
        "ref": "<40-character commit SHA>"
      }
    }
  },
  "enabledPlugins": {
    "sdlc@sdlc-hub": true
  },
  "permissions": {
    "deny": [
      "Read(.env)",
      "Read(.env.*)",
      "Read(*.env)",
      "Read(!.env.example)",
      "Read(!.env.sample)",
      "Read(!.env.template)",
      "Read(*.pem)",
      "Read(*.key)",
      "Read(*.p12)",
      "Read(*.pfx)",
      "Read(*.jks)",
      "Read(*.keystore)",
      "Read(id_rsa)",
      "Read(id_dsa)",
      "Read(id_ecdsa)",
      "Read(id_ed25519)",
      "Read(*.tfvars)",
      "Read(*.tfvars.json)",
      "Read(*.tfstate)",
      "Read(*.tfstate.backup)",
      "Read(.git-credentials)",
      "Read(.netrc)",
      "Read(.pgpass)",
      "Read(.pypirc)",
      "Read(~/.ssh/**)",
      "Read(~/.aws/**)",
      "Read(~/.gnupg/**)",
      "Read(~/.kube/config)",
      "Read(~/.docker/config.json)"
    ]
  }
}
```

### The hub pin (spec decision 3)

Read the hub's current commit with:

```bash
git ls-remote https://github.com/Secure-SDLC-Agents/sdlc-hub.git refs/heads/main
```

- The first field of the output is the SHA. Use it only when it is exactly 40 lowercase hexadecimal characters.
- Show it to the owner before writing it.
- A full SHA in `ref` pins the marketplace to that commit. Claude Code 2.1.324 or later is needed to load a marketplace pinned this way.
- If the command fails (offline, no git), write nothing for the marketplace, still write the deny rules, and tell the owner to run `/sdlc:init` again when online.

### Enabled plugins

- Enable only plugins listed in the hub marketplace at the pinned commit (spec §5). In v0.1 that is `sdlc@sdlc-hub`, once the release lists it.
- To check, read `.claude-plugin/marketplace.json` at the pinned commit with the read-only `gh api` call in `/sdlc:init`.
  - Before the release, its `plugins` list is empty, so leave `enabledPlugins` out.
  - Without `gh`, enable `sdlc@sdlc-hub` and say it is unconfirmed.
- Keys are `<plugin>@<marketplace>`; values are `true` or `false`.
- Never turn off a plugin the owner enabled.

### How the deny rules work

- Bare file names match at any depth (gitignore rules), so `Read(.env)` also covers `api/.env`.
- A `Read` deny also blocks `Edit` and `Write` on the same path.
- A rule that starts with `!` carves files out of the rules listed **before** it, in the same settings file. So the `!` rules stay right after the `.env` rules: `.env.example`, `.env.sample` and `.env.template` stay readable, like in the `protect-secret-files` hook.
- `~/` rules cover the owner's home folder.

These rules and the hooks are defense in depth, not a sandbox (ADR-0001):
- A shell command can still reach a file. `guard-dangerous-commands` asks before commands that print secret files.
- When a rule or hook blocks something, report it (safety rule 9).

### Merging into an existing file

1. Keep every key and rule the owner already has. Add only what is missing.
2. Add the missing deny rules in the order above, keeping each `!` rule after the `.env` rules.
3. Do not change these without asking; show them to the owner:
   - `"sdlc@sdlc-hub": false`;
   - a different `sdlc-hub` source;
   - a `permissions.allow` rule that re-opens a secret file;
   - `disableAllHooks`.
4. Show the merged file as a diff, and write it only after the owner approves.
5. The result must stay valid JSON. Read it back after writing.

## `.gitignore` lines

Append the lines that are missing, under a comment:

```gitignore
# SDLC Agents
.sdlc/findings/
.claude/settings.local.json
.env
.env.*
!.env.example
```

Do not reorder or remove the owner's lines. An existing line that un-ignores a secret file (for example `!.env`) is shown to the owner, not changed.
