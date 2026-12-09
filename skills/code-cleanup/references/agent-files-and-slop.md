# Multi-agent leftovers and AI slop

Read this for triage steps C (agent files) and E (debug/slop).

## Contents
1. Consolidating agent rule files
2. Agent scratch docs
3. AI slop patterns and fixes
4. Signs several agents collided on the same code

## 1. Consolidating agent rule files

Each tool reads its own file, and agents often write a new one instead of editing the
existing one. The result is rules that contradict each other ("use pnpm" vs "use npm",
"tabs" vs "2 spaces", "never touch /legacy" vs "migrate /legacy").

Known rule files: `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `GEMINI.md`, `QWEN.md`,
`.cursorrules`, `.cursor/rules/*.mdc`, `.windsurfrules`, `.windsurf/rules/*`, `.clinerules`
(file or dir), `.roo/rules*/`, `.github/copilot-instructions.md`, `.github/instructions/*`,
`.kiro/steering/*`, `.continue/rules/*`, `.junie/guidelines.md`, `.aider.conf.yml` +
`CONVENTIONS.md`, `.amazonq/rules/*`, `.trae/rules/*`. Nested ones in subfolders count too.

Procedure:
1. Read all of them. List every rule as a single line with its source file.
2. Check each rule against the code: does the project actually use pnpm? Is that folder
   still there? Rules that describe a past state are stale. Drop them.
3. Group into: agreed (keep once), stale (drop), contradictory (needs a decision).
4. Contradictions: pick the one the codebase actually follows, and list them for the
   user to confirm. Don't silently decide a policy question like "may agents push to main?".
5. Write one canonical file. `AGENTS.md` is the most widely read cross-tool name, and
   `CLAUDE.md` can just say `See @AGENTS.md` (or the reverse if the project is Claude-first,
   so follow what the user already uses). Keep it short: build/test commands, project layout,
   conventions that aren't obvious from the code, and hard "never do X" rules with a reason.
6. Replace the other tool files with a one-line pointer to the canonical file where that tool
   needs its own file, or delete them if the tool isn't used.
7. Make sure these files aren't in the deployed web root or served publicly.

## 2. Agent scratch docs

`*_SUMMARY.md`, `*_PLAN.md`, `PROGRESS.md`, `NOTES.md`, `TODO.md`, `HANDOFF.md`,
`FIXES_APPLIED.md`, `IMPLEMENTATION_*.md`, `FINAL_*.md`, `*_REPORT.md` and similar are
usually session logs, not documentation. For each one:
- Still-true, still-useful facts (how to deploy, why a weird workaround exists) → move into
  README or the canonical rules file.
- Open TODOs that matter → list them in the report (or the user's issue tracker), not in a
  random markdown file.
- Everything else → delete. Git keeps it.
Ask before deleting anything that looks hand-written by a human or is linked from README/docs.

## 3. AI slop patterns and fixes

| Pattern | Why it matters | Fix |
|---|---|---|
| `// ... rest of code unchanged`, `// existing code here` | An agent output a partial file and the elided part may really be **gone** | Check `git log -p` for what was there. Restore missing code or remove the comment if nothing is missing |
| `TODO: implement`, `throw new Error("Not implemented")`, `pass` stubs in shipped paths | Feature silently doesn't work | Implement if clear, else flag to the user |
| AI chat text ("Here's the updated code", "I've fixed...") in source | Sloppy, sometimes breaks syntax | Delete |
| Placeholder values (`your-api-key-here`, `example.com/api`, `changeme`, lorem ipsum) in deployed code | Broken feature or a fake config on the live site | Wire to real config/env var, or flag |
| Empty `catch {}` / `except: pass` | Hides real failures in production | Log or handle; keep an explicit comment when swallowing is intentional |
| Blanket `eslint-disable`, `@ts-nocheck`, bare `# type: ignore` | Agent silenced errors instead of fixing them | Remove and fix the underlying error, or narrow it to one line with a reason |
| Over-defensive code: `if (x !== null && x !== undefined && typeof x === 'object' && x)` stacks, try/catch around code that can't throw, re-validation of already-validated input | Noise that hides logic | Simplify where types/flow already guarantee it |
| Comment that restates the code (`// increment i`), banner comments, emoji headings | Noise | Delete. Keep *why* comments |
| Wrapper functions that just call another function with the same args | Indirection with no purpose | Inline |
| Multiple helpers doing the same thing (`formatDate`, `formatDateString`, `dateFormatter`) | Each agent wrote its own | Keep the most-used correct one, migrate callers, delete the rest |
| Unused imports/variables/params, dead feature flags always on/off | Dead code | Remove (verify with tooling) |
| Mixed styles in one module (callbacks + async/await, two HTTP clients, two state libs) | Each agent's preference | Converge on the project's dominant choice only where it's a local, safe change. Bigger migrations go in the report |
| Hard-coded copies of config (URLs, prices, IDs) scattered around | Drift waiting to happen | Centralise into the existing config module |

Debug leftovers: remove `console.log`/`print`/`var_dump`/`debugger`/`pdb`/`alert` that were
for debugging. Keep intentional, useful logging (startup info, errors, request logs). If
the project has a logger, use it.

## 4. Signs several agents collided

- `x.ts` and `x_v2.ts` / `newX.ts` / `x-fixed.ts` both present. Only one is imported.
- Same function defined twice in one file (the later one silently wins in JS/Python).
- Two routes/handlers for the same path, two config files for the same tool
  (`.eslintrc.js` + `eslint.config.js`, `tailwind.config.js` + `.ts`), two lockfiles
  (`package-lock.json` + `pnpm-lock.yaml` + `yarn.lock`). Keep the one the build uses.
- Duplicate dependencies doing the same job (`axios` + `node-fetch` + `got`; `moment` + `dayjs`).
- CSS: the same selector redefined in several files, `!important` wars.
- Repeated env var names with different spellings (`API_URL`, `API_BASE_URL`, `NEXT_PUBLIC_API`).

For each collision: find what is actually wired in (imports, build config, router), merge
any fix that only exists in the losing copy, then delete the loser.
