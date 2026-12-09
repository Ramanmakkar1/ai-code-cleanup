---
name: code-cleanup
description: Pre-deploy code cleanup and review for codebases that several AI agents (Claude, Codex, Cursor, Copilot, Qwen, Gemini...) and humans have all been editing. Finds and fixes duplicate code, commented-out dead code, debug leftovers, AI slop (placeholder stubs, "rest of code unchanged", chat text in code), real bugs, malware/backdoors/leaked secrets, stray backup and scratch files, and conflicting agent rule files (CLAUDE.md, AGENTS.md, .cursorrules, plan/summary .md files), without changing behaviour or design. Use this whenever the user asks to clean up, tidy, de-slop, audit, sanitize, review before going live, "make it production ready", remove dead/duplicate/unwanted code, check for malware or secrets, or merge the mess multiple AIs left behind, even if they don't say "cleanup" and even for a single folder.
---

# Code cleanup (pre-deploy)

Goal: the code that reaches the live server is the code that should be there. That means
one copy of each piece of logic, no dead or commented-out code, no leftovers from
agents, no hidden malicious code, and one consistent set of rules for future agents.
The site or app must **look and behave exactly the same afterwards**, apart from
bugs you fixed on purpose.

Cleanup is risky because deleting looks safe. Most damage comes from removing something
that was dynamically referenced, or from "fixing" behaviour that someone depended on. The
workflow below is built around that: scan → triage → small verified batches → report.

## 0. Safety first (do not skip)

1. Find the real project root and what actually deploys (Dockerfile, CI workflow, deploy
   script, `package.json` build, server path). Cleanup that touches non-deployed folders is
   lower priority.
2. Make a checkpoint you can roll back to:
   - git repo: understand `git status` first and never discard uncommitted work. Always
     create a branch `cleanup/<YYYY-MM-DD>`. If the tree is dirty, commit the WIP on that
     branch as `wip: state before cleanup` so it's separate from your changes. Don't commit
     it on the main branch.
   - no git: copy the folder to a sibling `<name>-pre-cleanup-<date>` (excluding
     `node_modules`), then `git init` + commit in the original so every batch is revertible.
3. **Run the scanner (step 1) before you build or install anything.** Read the
   `package.json` install hooks and the HIGH security hits first. A malicious `postinstall`
   runs the moment someone types `npm install`, and that includes you making a baseline.
4. Record a baseline only once install hooks look clean: run the existing build,
   type-check, lint and tests, and note what already fails. Otherwise you can't tell what you broke.
   If the project is a website, take screenshots of key pages now (they're the
   "looks the same" check at the end).
5. Never read out, print, commit or move secret values. Refer to them by file and line only.

## 1. Scan

Run the bundled scanner (read-only, stdlib Python, respects `.gitignore`):

```bash
python <skill-dir>/scripts/scan.py <project-root> --max 60 --json <temp-dir>/scan-before.json
```

Write the JSON to a temp/scratch folder **outside** the project so it never gets committed
or deployed. You re-run the scan at the end to show before/after counts.

It reports candidates in these groups: security hits (HIGH/MED/LOW), secret files, npm
install hooks, merge-conflict markers, agent rule files, agent scratch docs, stray files,
committed build output, identical files, duplicated blocks, commented-out code, debug
leftovers, and AI-slop markers. **Every item is a candidate, not a verdict.** Regex can't
tell a logger from a leftover `console.log`, or a test fixture key from a leak. You decide
by reading the code.

Point it at the project, not a giant parent folder (it walks everything not ignored).
Supplement with what the project already has: `npx tsc --noEmit`, `eslint`, `ruff`,
`npx knip` / `ts-prune` / `vulture` (unused exports/files), `npm audit` / `pip-audit`,
and `npx jscpd` for duplication. Use whichever are installed, and don't install heavy
tooling into the user's project without asking.

## 2. Triage, in this order

Work highest-risk first, because a security problem makes the rest moot.

### A. Security / malware: stop and report before cleaning
Read `references/security.md` for what each pattern means and how to judge it.
For every HIGH hit and any MED hit in deployed code:
- Read the surrounding code and `git log -p --follow <file>` / `git blame` for the lines:
  who added it, when, alongside what. Injected code often arrives in an unrelated commit,
  a dependency bump, a `postinstall` script, a CI workflow, or a minified "vendor" file.
- Do **not** run suspicious code to "see what it does". Decode base64/hex statically.
- Confirmed or likely malicious → **stop editing**. Finish the rest of the triage read-only
  so the report is complete, then report: file:line, what it does, the commit that
  introduced it, and what it could have exposed. Don't carry on with cosmetic batches as
  if nothing happened. The important questions are the user's: is the live server
  already compromised, which keys need rotating, and how did it get in.
  Once the user says go ahead, removing the malicious code is the first batch (its own
  commit, so it's easy to show), then continue from B.
- Leaked secret in source/git history → remove it from the code (move to env var), and tell
  the user it **must be rotated**. Deleting the line does not un-leak it.

### B. Merge-conflict markers and broken code
`<<<<<<<` / `>>>>>>>` in deployed files are bugs. Resolve them by reading both sides and the
history, and make sure the result builds.

### C. Conflicting AI-agent files
Several agents each leave their own rules (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`,
`GEMINI.md`, `.github/copilot-instructions.md`...) and scratch docs (`FIX_PLAN.md`,
`IMPLEMENTATION_SUMMARY.md`, `PROGRESS.md`...). Read `references/agent-files-and-slop.md`
for the consolidation procedure. In short: one canonical rules file, the others reduced to
a one-line pointer or removed, contradictions settled by the user, and scratch docs
removed after anything still true has moved into the canonical file or README.
Make sure none of them are served by the web server (`/CLAUDE.md` reachable on a live site
is an information leak).

### D. Dead and duplicate code
- **Commented-out code**: delete it. Git history is the archive. Keep comments that
  explain *why*, and keep a commented example in docs/config templates if it's clearly
  documentation.
- **Stray files** (`*.bak`, `foo_old.js`, `utils_v2.ts`, `file (1).py`, `check-login3.py`
  at the root, `.log` files): check that nothing imports or references them
  (grep the basename *without* extension, including in HTML, configs, build scripts, and
  dynamic `import()`/`require` strings) before deleting. When `x.js` and `x_v2.js` both
  exist, find which one is actually wired in, then merge any fix that only lives in the
  other one before deleting it.
- **Duplicate code**: extract a shared function only when the copies really are the same
  concept and are likely to change together. Two similar React forms that will diverge are
  better left alone than squeezed into a flag-riddled abstraction. Prioritise duplicates
  where the copies have **already drifted** (one got a bug fix, the other didn't). That's
  where duplication causes real bugs.
- **Unused code** (exports, functions, CSS classes, dependencies): verify with
  a whole-repo search plus the tooling above. Be careful with anything reached by
  name: routes, framework conventions (Next.js pages, `getServerSideProps`), DI, reflection,
  templates, CMS, cron jobs, public APIs, CSS classes built from strings.

### E. Debug leftovers and AI slop
See `references/agent-files-and-slop.md`. Remove `console.log`/`print`/`debugger`/`pdb`
used for debugging, but keep intentional logging (a server's request log, error logging).
If the project has a logger, route useful ones through it. Fix or flag:
`// ... rest of code unchanged` (code may actually be **missing**, so check the git history
for what was there), `TODO: implement` stubs that ship, empty `catch {}`, placeholder keys,
AI chat text in code, and blanket `eslint-disable`/`@ts-nocheck`.

### F. Bugs
Review the code you touched and the hot paths for real defects: logic errors, unhandled
errors, races, missing `await`, wrong env var names, null handling, off-by-one, SQL/HTML
injection, missing auth checks. If the `/code-review` skill is available, use it on the
cleanup diff and the riskiest files. Fix clear bugs; report anything that changes product
behaviour and let the user decide.

### When a decision is the user's and you can't ask
Some calls belong to the user: contradicting agent rules, deleting a doc that looks
hand-written, behaviour changes, anything security-related. If you can ask (a question
tool or the chat), batch these into one question. If you're running unattended, take the
conservative option: keep the file, follow what the code already does, make no
behaviour change. Then list it under "Needs your attention" with your recommendation.
Never guess on a destructive or security decision just to finish the job.

## 3. Apply in small, verified batches

One category per batch (e.g. "remove commented-out code", "delete stray backup files",
"consolidate agent rules", "dedupe price formatting"). After each batch:
1. Re-run build / type-check / lint / tests. Compare to the baseline. Any new failure → fix or revert that batch.
2. If git: commit with a message saying what and why (`cleanup: remove 14 commented-out blocks in src/`).

Small batches make every change reviewable and revertible on its own, which matters
when one of 200 deletions turns out to be load-bearing.

**Do not**: reformat whole files (it buries real changes in noise), rename public
APIs/routes/env vars, change visual design/CSS/copy, upgrade dependencies, or "improve"
working code beyond the cleanup goal. Those are separate tasks. Never deploy as part of
this skill. Hand the user a clean branch and let them ship.

## 4. Final check and report

- Build/tests back to at least baseline. For websites, compare screenshots of the key pages
  against the baseline ones.
- Re-run `scan.py` and include the before/after counts.
- Confirm nothing deploy-sensitive is shipped: `.env`, keys, agent `.md` files, `*.bak`,
  logs, source maps if they shouldn't be public.

Report format:

```markdown
# Cleanup report: <project> (<date>)
Status: complete | stopped at <step> because <reason>
## Needs your attention (security / decisions)
- ...each with file:line, what it is, recommended action (e.g. rotate key X)
## Done
| Category | Changes | Files |  (one row per batch, with commit hash if git)
## Bugs fixed
## Planned next (if stopped early or review-only)
- ...batch by batch, so the user can approve and you can resume
## Left alone on purpose (and why)
## Verification
- build/lint/tests: before → after
- scan counts: before → after
- branch to review: cleanup/<date>
```

If the user asked for review only ("check", "audit", "what's wrong"), stop after triage
and deliver the report with recommended actions. Don't edit.
