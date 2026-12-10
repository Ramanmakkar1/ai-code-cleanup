# AI Code Cleanup

[![Claude Code skill](https://img.shields.io/badge/Claude%20Code-skill-0d9488)](https://ramanmakkar1.github.io/ai-code-cleanup/) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE) [![Website](https://img.shields.io/badge/website-ai--code--cleanup-0f172a)](https://ramanmakkar1.github.io/ai-code-cleanup/)

**A Claude Code skill that cleans up codebases written by several AI models before they go live: duplicate code, commented-out dead code, AI slop, bugs, malware and leaked secrets, and conflicting AI rule files.**

When Claude, Codex, Cursor, Copilot, Gemini, Qwen and humans all edit the same project, each one leaves its own mess: `utils_v2.ts` next to `utils.ts`, the same helper written three times, `// ... rest of code unchanged` where code went missing, `console.log` everywhere, `FIX_PLAN.md` and `IMPLEMENTATION_SUMMARY.md` in the root, and a `CLAUDE.md`, `AGENTS.md` and `.cursorrules` that contradict each other. Then it all gets deployed to the live server.

This skill gives Claude a safe, repeatable workflow to clean that up **without changing how the app looks or behaves**:

1. **Safety first**: checkpoint branch, baseline build/tests/screenshots.
2. **Scan**: a bundled, read-only scanner (`scan.py`, Python stdlib, no dependencies) lists candidates.
3. **Triage by risk**: security → conflict markers → agent files → dead/duplicate code → slop → bugs.
4. **Fix in small verified batches**: re-run the build/tests after each batch, one commit per batch.
5. **Report**: what changed, what needs your decision (e.g. keys to rotate), before/after counts.

It never deploys. You get a clean branch to review and ship.

**Website:** https://ramanmakkar1.github.io/ai-code-cleanup/

## What it finds and fixes

| Area | Examples |
|---|---|
| Malware and backdoors | `eval(atob(...))`, PHP webshells, `curl ... \| sh` in `postinstall`, crypto miners, reverse shells, hidden iframes, env vars sent to Discord/Telegram webhooks |
| Secrets | API keys and private keys in code, tracked `.env` files, disabled TLS verification |
| Multi-agent leftovers | `CLAUDE.md` / `AGENTS.md` / `.cursorrules` / `GEMINI.md` / Copilot instructions consolidated into one source of truth, and `*_PLAN.md` / `*_SUMMARY.md` scratch docs removed |
| Duplicate code | identical files, copy-pasted blocks, `x.js` vs `x_v2.js`, three versions of `formatDate` |
| Dead code | commented-out code, `*.bak` / `*_old.*` / `file (1).js`, unused exports, ad-hoc `test-*.py` scripts |
| AI slop | `// ... existing code`, `TODO: implement` stubs, `your-api-key-here`, chat text in code, empty `catch {}`, blanket `@ts-nocheck` |
| Debug leftovers | `console.log`, `debugger`, `pdb`, `var_dump`, `alert` |
| Bugs | merge-conflict markers, missing `await`, swallowed errors, injection risks |

## Install

**As a Claude Code plugin:**

```
/plugin marketplace add Ramanmakkar1/ai-code-cleanup
/plugin install code-cleanup@ai-code-cleanup
```

**Or copy the skill folder** into your personal skills directory:

```bash
git clone https://github.com/Ramanmakkar1/ai-code-cleanup
cp -r ai-code-cleanup/skills/code-cleanup ~/.claude/skills/
```

(Windows: copy `skills\code-cleanup` to `%USERPROFILE%\.claude\skills\`.)

## Use

Just ask Claude in your project:

> clean up this repo before it goes live, several AIs have been working on it

> check this site for malware and leaked keys before I deploy

> we have CLAUDE.md, AGENTS.md and .cursorrules all saying different things, sort it out

> audit only, don't change anything

Run the scanner on its own (read-only):

```bash
python skills/code-cleanup/scripts/scan.py /path/to/project --max 60 --json scan.json
```

## Layout

```
skills/code-cleanup/
├── SKILL.md                        # the workflow Claude follows
├── scripts/scan.py                 # read-only candidate scanner
└── references/
    ├── security.md                 # how to judge malware/secret hits
    └── agent-files-and-slop.md     # consolidating AI rule files, slop patterns
```

## Principles

- Every scanner hit is a candidate. Claude reads the code before changing it.
- Behaviour and design stay the same. No reformatting, renames, dependency upgrades or redesigns.
- Malicious code or leaked keys stop the cleanup and get reported first. Deleting a leaked key doesn't un-leak it, so it has to be rotated.
- Small, revertible batches, verified against a baseline.

## Search keywords

AI code cleanup, AI-generated code cleanup, Claude Code skill, remove duplicate code, remove commented-out code, dead code removal, AI slop, code review before deploy, malware scan, secret scanning, multi-agent AI coding, CLAUDE.md AGENTS.md cursorrules, code deduplication, clean code, maintainable software.

## License

MIT
