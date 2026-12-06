---
type: regex
weight: 1
pattern: 'inception:\s+status:\s*in-progress'
target:
  source: file
  path: .sdlc/state.yaml
---

Nothing is approved before the owner answers: the inception phase stays in-progress.
