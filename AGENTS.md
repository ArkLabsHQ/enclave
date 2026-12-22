# Agent guidelines

## Code layout

- In a Go file, put type definitions at the top, after the imports and
  constants. Put a struct's methods directly after it, and types without methods
  before those that have them.

- In a Go file, put functions that are not methods at the bottom, after the
  methods.

- Keep code comments short: one line where it will do.

- In a Go test file, put Test* functions above any helpers or type definitions.

## Naming

- Name variables, parameters, functions and types after what they mean in the
  domain, for example `readVersion`, `insertIfEarliest`, `GenerationState`.
  Avoid generic names such as `visit`, `handle`, `process`, `data` or a bare
  `State`, and don't reuse a name that already means something else nearby.
