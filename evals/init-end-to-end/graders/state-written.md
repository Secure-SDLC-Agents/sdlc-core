---
type: regex
weight: 1
pattern: 'current_phase:\s*inception'
target:
  source: file
  path: .sdlc/state.yaml
---

The state starts at the inception phase.
