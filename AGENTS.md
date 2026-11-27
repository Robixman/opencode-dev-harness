# AGENTS.md

## Repository Map

A full codemap is available at `codemap.md` in the project root.

Before working on any task, read `codemap.md` to understand:
- Project architecture and entry points
- Directory responsibilities and design patterns
- Data flow and integration points between modules

For deep work on a specific folder, also read that folder's `codemap.md`.

Before planning any change, complete the **Planning Surface Inventory** section at
the end of `codemap.md`: every artifact class the plan touches pulls its listed
build/release/verify consumers into plan scope, each with its own verification pass
(a new image, compose file, deploy-bundle artifact or pinned knob puts
`scripts/build-images.sh` and `scripts/release.sh` in scope by default).

## Cloned Dependency Source

Read-only dependency source repositories are available under
`.slim/clonedeps/repos/` for inspection. Do not edit these clones.

- `.slim/clonedeps/repos/openchamber__openchamber/` - `https://github.com/openchamber/openchamber.git` at `v2.8.1`; OpenChamber server/UI source for entrypoint API and small-model settings.
- `.slim/clonedeps/repos/alvinunreal__oh-my-opencode-slim/` - `https://github.com/alvinunreal/oh-my-opencode-slim.git` at `v3.0.8`; preset schema and installer source for seed merge debugging.
- `.slim/clonedeps/repos/anomalyco__opencode/` - `https://github.com/anomalyco/opencode.git` at `v2.4.2`; OpenCode CLI source for config layering and serve behavior.
- `.slim/clonedeps/repos/data-privacy-stack__presidio/` - `https://github.com/data-privacy-stack/presidio.git` at `2.2.366`; analyzer/anonymizer source for custom EMP/SKU/EMAIL recognizers and placeholder operators.
- `.slim/clonedeps/repos/openai__privacy-filter/` - `https://github.com/openai/privacy-filter.git` at `f7f00ca`; fallback local NER taxonomy and span decoding for free-text redaction.
- `.slim/clonedeps/repos/speakeasy-api__restricted-sql-mcp/` - `https://github.com/speakeasy-api/restricted-sql-mcp.git` at `55fd424`; AST-based SQL policy and red-team tests for the MCP gateway complement (AGPL reference, do not copy).
- `.slim/clonedeps/repos/jaypokale__chisle/` - `https://github.com/JayPokale/Chisle.git` at `v3.14.2`; installer source for the `--only opencode` seed layout, ruleset fence and v2 compression plugin.
