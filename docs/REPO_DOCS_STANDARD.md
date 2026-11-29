# Repo Docs Standard — the 6-document rule

**Applies to:** every repository — product, system, app, idea, client work —
existing and new.
**Audience:** every agent (Claude, Codex, OpenCode, Gemini/Antigravity, Cursor,
Copilot, Qoder) and every human who touches the repo.

## The rule

Every repository carries exactly **six living documents** under `docs/`. They are
the single source of truth for what the repo is, why it exists, how it works and
how to build it.

| # | File | Answers |
|---|------|---------|
| 01 | `docs/01-product-requirement.md` | PRD — what are we building, for whom, why; in/out of scope; how success is measured |
| 02 | `docs/02-technical-requirement.md` | TRD — stack, architecture, interfaces, constraints, non-functional requirements |
| 03 | `docs/03-app-flow.md` | User journeys and screens; states, transitions, edge cases, empty/error/loading |
| 04 | `docs/04-design-brief.md` | Visual and interaction direction — tone, tokens, components, accessibility |
| 05 | `docs/05-backend-schema.md` | Data model: entities, relationships, tenancy, indexes, retention, API contracts |
| 06 | `docs/06-implementation-plan.md` | Phases, tasks with owners, dependencies, rollout, rollback, risks |

No agent writes code in a repo before reading all six. If one is missing or
out of date relative to the code, the agent **updates it first, then builds**.

## The rule only exists if it is checkable

Six empty templates satisfy the letter of this rule and tell a newcomer nothing.
That has happened in real repos. Two mechanisms prevent it:

1. Every template carries `Status: UNFILLED`. Filling a doc replaces that line.
2. `check.sh` exits non-zero while any doc is missing or UNFILLED, so a CI job
   or pre-commit hook can gate on it.

`install.sh` copies the templates in and wires the agent-awareness files. It
never overwrites an existing document, and it never writes content of its own —
generated prose that reads like a spec is worse than an honest blank.

## Layout

```
<repo>/
  docs/
    01-product-requirement.md
    02-technical-requirement.md
    03-app-flow.md
    04-design-brief.md
    05-backend-schema.md
    06-implementation-plan.md
    REPO_DOCS_STANDARD.md   (this file, copied in)
  AGENTS.md  CLAUDE.md  GEMINI.md      (each carries the marker-guarded rule)
```

Agent awareness: `AGENTS.md` is the cross-tool convention and the first read for
most agents. `CLAUDE.md`, `GEMINI.md`, `.cursor/rules/` and
`.github/copilot-instructions.md` cover the tools with their own filenames. All
of them hold the same block between `<!-- repo-docs-standard:start -->` and
`:end -->`, so re-running `install.sh` updates every copy at once.

The same rule is written **per user** as well, by `install-global.sh`, into each
agent's own instruction file (`~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`,
`~/.config/opencode/AGENTS.md`, `~/.gemini/GEMINI.md`). The repo copy tells an
agent what a repository does; the per-user copy tells a new repository what the
house rule is before anyone creates it.

## New repos and new ideas

1. `~/Projects/_repo-docs-standard/install.sh /path/to/repo`
2. Fill each doc from the code as it exists, not from intent. Where a document
   states a fact about a running system — versions, ports, counts — read it from
   the system.
3. Commit the six docs **before** feature code.

## Keeping them current

- Version-controlled with the code, updated in the same change as anything that
  alters scope, stack, flows, design, schema or plan.
- A doc that contradicts the code is a bug in the doc. Fix the doc in that
  commit, and say which one was wrong.
- Prefer recording the system **as built**, including its inconsistencies, over
  writing the system as wished. A contributor needs to know what they will meet.
- Historical dated entries stay history; add a new section instead of rewriting
  an audit trail.

Source of truth for this standard: `/Users/alaudinburki/Projects/_repo-docs-standard/`.
