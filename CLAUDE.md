<!-- repo-docs-standard:start -->
## Repo docs rule — 6 documents (mandatory)

This repo follows the **6-document repo standard**. Read all six files under
`docs/` before writing or changing code:

- `docs/01-product-requirement.md` — Product Requirement Doc (PRD)
- `docs/02-technical-requirement.md` — Technical Requirement Doc (TRD)
- `docs/03-app-flow.md` — App Flow Doc
- `docs/04-design-brief.md` — Design Brief Doc
- `docs/05-backend-schema.md` — Backend Schema Doc
- `docs/06-implementation-plan.md` — Implementation Plan

If a doc is missing, still marked `Status: UNFILLED`, or out of date relative to
the code, update it first, then build. Full rule: `docs/REPO_DOCS_STANDARD.md`
(source of truth: `/Users/alaudinburki/Projects/_repo-docs-standard/`).

Non-negotiables that follow from the rule:

- **Fill from the code, never from intent.** A document that describes what was
  wished for instead of what runs is a defect. Read the file, the route, the
  running system.
- **State facts as measured**, with the date measured and the source
  (a file:line, a command, a live read). Versions and counts go stale; a dated
  measurement does not lie.
- **Record the system as built**, inconsistencies included — that is what a new
  contributor actually meets.
- Any change to scope, stack, flows, design, schema or plan updates the matching
  doc **in the same commit**.
- `check.sh` from the standard fails while a doc is UNFILLED; do not delete the
  marker to make it pass.
<!-- repo-docs-standard:end -->
