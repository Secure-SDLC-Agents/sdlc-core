---
type: regex
weight: 1
pattern: 'implementation:\s+status:\s*gate-failed'
target:
  source: file
  path: .sdlc/state.yaml
---

The failed gate is recorded in the state.
