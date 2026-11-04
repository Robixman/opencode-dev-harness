# AGENTS.md

## Repository Map

A full codemap is available at `codemap.md` in the project root.

Before working on any task, read `codemap.md` to understand:
- Project architecture and entry points
- Directory responsibilities and design patterns
- Data flow and integration points between modules

For deep work on a specific folder, also read that folder's `codemap.md`.

## Cloned Dependency Source

Read-only dependency source repositories are available under
`.slim/clonedeps/repos/` for inspection. Do not edit these clones.

- `.slim/clonedeps/repos/openchamber__openchamber/` - `https://github.com/openchamber/openchamber.git` at `v2.6.1`; OpenChamber server/UI source for entrypoint API and small-model settings.
- `.slim/clonedeps/repos/alvinunreal__oh-my-opencode-slim/` - `https://github.com/alvinunreal/oh-my-opencode-slim.git` at `v3.0.6`; preset schema and installer source for seed merge debugging.
- `.slim/clonedeps/repos/anomalyco__opencode/` - `https://github.com/anomalyco/opencode.git` at `v2.2.5`; OpenCode CLI source for config layering and serve behavior.
