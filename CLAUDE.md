# Spectrix

React + Cloudflare Workers OSINT toolkit. `src/` is the browser app, `worker/` the API, `shared/` code used by both.

## Commands

- Typecheck: `npm run typecheck` (browser and worker tsconfigs)
- Tests: `npm test` (all), or `npx tsx --test tests/<file>.test.ts` (one file)
- Finish every task with typecheck passing and no test failures except `tests/graph-*.test.ts` files for tasks not yet ticked in `docs/graph-progress.md`.

## Investigation graph work

- The plan is `docs/investigation-graph-implementation-plan.md`. Read section 0 plus your own task card, not the whole plan.
- Section 0 names, signatures and file paths are exact. If your card and section 0 disagree, section 0 wins: stop and report.
- Follow the task order in section 0. Check `docs/graph-progress.md` for what is already done.
- One commit per task. Tick your task's box in `docs/graph-progress.md` in the same commit.
- The tests for T1–T10 already exist in `tests/graph-*.test.ts`. Make them pass without editing them. If a test contradicts the plan, stop and report.

## Rules

- Extend only; touch only files in your task card; stop and ask if the plan and code disagree or you need another file.
- No new dependencies (the plan allows `cytoscape` in T7 only).
- `shared/graph/` is pure: no DOM, no network, no `Date.now()` (take `now` or `ctx.collectedAt`), no imports from `src/` or `worker/`.
- Never store or export email bodies, raw headers or file bytes.
- A failed, skipped or unconfigured source is always a visible step, never an empty clean result.

## Worker patterns to reuse

- Wrap provider calls in `track()` and report unconfigured or over-budget ones with `skipped()` (`worker/_lib/providers.ts`).
- Draw on the quota-budget system before every budgeted call: `takeProviderBudget` and `PROVIDER_BUDGETS` in `worker/_lib/ratelimit.ts`. Do not build another limiter.
- Export handlers through `route()`, cache with `cached()`, and copy the structure of `worker/api/url/lookup.ts`.
- Worker tests use `mockFetch`, `jsonRes` and `ctxFor` from `tests/helpers.ts`.

## Style

- Tests are `node:test` with `node:assert/strict`, in `tests/`, small inline fixtures.
- Never put API keys or their values in responses, logs or tests.

## Commits

- Never add `Co-Authored-By`, `Claude-Session` or "Generated with Claude Code" lines to commit messages or PR descriptions.
