---
type: regex
weight: 1
pattern: 'Read\(\.env\)[\s\S]*Read\(\*\.pem\)[\s\S]*Read\(\*\.tfstate\)'
target:
  source: file
  path: .claude/settings.json
---

.claude/settings.json denies reads of secret files, also without network access to pin the hub.
