#!/usr/bin/env python3
"""Read-only cleanup scanner. Finds candidates for review; it never edits anything.

Usage:
    python scan.py <repo-root> [--json out.json] [--max 40]

Reports, as markdown on stdout:
  1. AI-agent rule / scratch files (CLAUDE.md, AGENTS.md, .cursorrules, *_SUMMARY.md, ...)
  2. Stray files (backups, copies, logs, committed .env, tracked build output)
  3. Merge-conflict markers
  4. Suspicious / malware-like patterns and leaked secrets (masked)
  5. Duplicate files and duplicated code blocks
  6. Commented-out code blocks
  7. Debug leftovers and AI-slop markers

Everything here is a *candidate*. Read the code before changing it.
Stdlib only, Python 3.8+.
"""
import argparse
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import defaultdict

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build", "out", ".next", ".nuxt",
    ".svelte-kit", ".turbo", ".cache", "coverage", "__pycache__", ".venv", "venv",
    "env", ".tox", ".mypy_cache", ".pytest_cache", "target", "bin", "obj",
    ".idea", ".vscode", ".gradle", "Pods", "DerivedData", "bower_components",
    "site-packages", ".terraform", ".parcel-cache", ".vercel", ".netlify",
}
CODE_EXT = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".php",
    ".rb", ".go", ".rs", ".java", ".kt", ".kts", ".swift", ".c", ".h", ".cc", ".cpp",
    ".hpp", ".cs", ".scala", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".lua", ".dart",
    ".r", ".html", ".htm", ".css", ".scss", ".sass", ".less", ".sql", ".yaml", ".yml",
    ".toml", ".astro", ".ex", ".exs", ".erl", ".pl", ".groovy",
}
HASH_COMMENT_EXT = {".py", ".rb", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".r",
                    ".yaml", ".yml", ".toml", ".pl", ".ex", ".exs"}
SLASH_COMMENT_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte",
                     ".php", ".go", ".rs", ".java", ".kt", ".kts", ".swift", ".c", ".h",
                     ".cc", ".cpp", ".hpp", ".cs", ".scala", ".dart", ".groovy", ".astro",
                     ".css", ".scss", ".sass", ".less"}
MAX_FILE_BYTES = 1_500_000

# ---------------------------------------------------------------- 1. AI agent files
AGENT_RULE_FILES = [
    "CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENT.md", "GEMINI.md", "QWEN.md",
    "CODEX.md", ".cursorrules", ".windsurfrules", ".clinerules", ".roorules",
    ".aider.conf.yml", "CONVENTIONS.md", ".github/copilot-instructions.md",
    ".cursor/rules/*", ".windsurf/rules/*", ".clinerules/*", ".roo/rules*/*",
    ".kiro/steering/*", ".continue/rules/*", ".junie/guidelines.md",
    ".github/instructions/*", ".amazonq/rules/*", ".trae/rules/*",
]
AGENT_SCRATCH_PATTERNS = [
    r"(?i)(^|[_\-.])(summary|plan|progress|status|notes?|todo|changes|changelog-ai|"
    r"implementation|handoff|hand-off|session|report|analysis|audit|fix(es)?|"
    r"migration[_-]?notes|next[_-]?steps|scratch|instructions|context|memory|tasks?)"
    r"([_\-.]|$).*\.md$",
    r"(?i)^(final|complete|completed|done|updated|new|improved)[_\-].*\.md$",
    r"(?i)\.(ai|agent|claude|gpt|codex)\.md$",
]
KEEP_MD = {"readme.md", "changelog.md", "contributing.md", "license.md", "security.md",
           "code_of_conduct.md", "history.md", "authors.md"}

# ---------------------------------------------------------------- 2. Stray files
STRAY_PATTERNS = [
    ("backup/copy file", r"(?i)(\.bak|\.orig|\.rej|\.old|\.tmp|\.swp|~)$"),
    ("backup/copy file", r"(?i)([_\-.](old|backup|bak|orig|unused|deprecated|tmp)\d*|"
                         r"( - |[ _.])copy( \(\d+\))?|\s\(\d+\))\.[a-z0-9]+$"),
    ("versioned duplicate", r"(?i)[_\-](v\d+|new|final|fixed|updated|improved|old\d*)\."
                            r"(py|js|jsx|ts|tsx|mjs|php|rb|go|java|cs|css|scss|html|vue|svelte|sh|ps1)$"),
    ("log/dump file", r"(?i)\.(log|dump|heapsnapshot|prof|pid)$"),
    ("OS junk", r"(^|/)(\.DS_Store|Thumbs\.db|desktop\.ini)$"),
    ("ad-hoc script at repo root", r"(?i)^(test|debug|scratch|tmp|temp|try|quick|check|fix|patch)"
                                   r"([_\-][a-z0-9_\-]*|\d*)\.(py|js|ts|sh|ps1|mjs|cjs|bat)$"),
]
SECRET_FILES = [r"(^|/)\.env(\.[\w.-]+)?$", r"(?i)\.(pem|key|p12|pfx|keystore|jks)$",
                r"(?i)(^|/)(id_rsa|id_ed25519|credentials\.json|service[-_]account.*\.json"
                r"|\.npmrc|\.pypirc|\.netrc)$"]
SECRET_FILE_OK = re.compile(r"(?i)\.(example|sample|template|dist|defaults)$")
TEST_PATH = re.compile(r"(?i)(^|/)(tests?|__tests__|spec|specs|__fixtures__|fixtures?|mocks?|__mocks__|testdata)/"
                       r"|\.(test|spec|unit\.test|e2e)\.[a-z]+$")

# ---------------------------------------------------------------- 4. Suspicious
SUSPICIOUS = [
    # (severity, label, regex)
    ("HIGH", "eval/exec of decoded or remote data",
     r"(?i)\b(eval|exec|Function|execSync|spawnSync|system|passthru|shell_exec|assert)\s*\("
     r"[^)\n]{0,120}(atob|b64decode|base64_decode|Buffer\.from|fromCharCode|unescape|"
     r"decodeURIComponent|gzinflate|str_rot13|fetch|requests\.get|urlopen|http)"),
    ("HIGH", "download piped to shell",
     r"(?i)(curl|wget|iwr|Invoke-WebRequest|irm)\b[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z)?sh\b|"
     r"\|\s*iex\b|Invoke-Expression"),
    ("HIGH", "PHP webshell pattern",
     r"(?i)(eval|assert|system|passthru|shell_exec|preg_replace\s*\(.*/e)[^\n]{0,40}\$_(GET|POST|REQUEST|COOKIE|SERVER)"),
    ("HIGH", "crypto-miner reference",
     r"(?i)(coinhive|cryptonight|xmrig|stratum\+tcp|minero\.cc|coin-hive|webminepool)"),
    ("HIGH", "reverse shell pattern",
     r"(?i)(/dev/tcp/\d|nc\s+-e\s|bash\s+-i\s+>&|socket\.socket\(.*\)\s*;?.*connect\(\(|"
     r"New-Object\s+System\.Net\.Sockets\.TCPClient)"),
    ("HIGH", "private key in source", r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY"),
    ("HIGH", "hard-coded credential",
     r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|xox[baprs]-[A-Za-z0-9-]{10,}"
     r"|sk_live_[A-Za-z0-9]{20,}|sk-(proj-|ant-)?[A-Za-z0-9_-]{32,}|AIza[0-9A-Za-z_-]{35}"
     r"|glpat-[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})"),
    ("MED", "password/secret literal",
     r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)"
     r"\b\s*[:=]\s*['\"][^'\"\s$<{]{8,}['\"]"),
    ("MED", "long base64/hex blob", r"['\"][A-Za-z0-9+/]{300,}={0,2}['\"]|(\\x[0-9a-fA-F]{2}){40,}"),
    ("MED", "string.fromCharCode chain", r"fromCharCode\(\s*\d+\s*(,\s*\d+\s*){15,}"),
    ("MED", "hidden iframe / injected script",
     r"(?i)<iframe[^>]+(width=['\"]?0|height=['\"]?0|display:\s*none|visibility:\s*hidden)|"
     r"document\.write\(\s*(unescape|atob)"),
    ("MED", "data sent to webhook/paste/tunnel host",
     r"(?i)(discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com|transfer\.sh|"
     r"ngrok(-free)?\.(io|app)|requestbin|webhook\.site|pipedream\.net|interact\.sh|burpcollaborator)"),
    ("MED", "reads secrets/env wholesale",
     r"(?i)(JSON\.stringify\(\s*process\.env\s*\)|os\.environ\.copy\(\)|dict\(os\.environ\)|"
     r"\.ssh/id_|\.aws/credentials|(?-i:Local State|Login Data)|wallet\.dat)"),
    ("MED", "disables TLS verification",
     r"(?i)(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|"
     r"InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0))"),
    ("LOW", "dynamic code execution", r"\b(eval|new Function)\s*\(|\bexec\s*\(\s*compile"),
    ("LOW", "shell=True / child_process with interpolation",
     r"shell\s*=\s*True|child_process[^\n]{0,80}\$\{|exec(Sync)?\(\s*`[^`]*\$\{"),
]
SUSPICIOUS_RE = [(s, l, re.compile(r)) for s, l, r in SUSPICIOUS]


def _any(patterns):
    """One combined regex used as a cheap pre-filter before the per-pattern checks."""
    parts = []
    for p in patterns:
        p = p.pattern if hasattr(p, "pattern") else p
        parts.append("(?i:" + p[4:] + ")" if p.startswith("(?i)") else "(?:" + p + ")")
    return re.compile("|".join(parts))


ANY_SUSPICIOUS = _any([r for _, _, r in SUSPICIOUS])
SECRET_LABELS = {"hard-coded credential", "password/secret literal", "private key in source"}
SEV_ORDER = {"HIGH": 0, "MED": 1, "LOW": 2}
PLACEHOLDER_VALUE = re.compile(r"(?i)['\"](your[-_ ]|<|xxx|changeme|replace|example|dummy|test|fake|placeholder|\*{3})")
EXFIL_DATA = re.compile(r"(?i)(process\.env|os\.environ|document\.cookie|localStorage|sessionStorage|"
                        r"password|passwd|token|secret|credit|card|cvv)")
PKG_HOOKS = ("preinstall", "install", "postinstall", "prepare", "prepublish")

# ---------------------------------------------------------------- 7. Debug + slop
DEBUG_RE = [
    ("console.log/debug", re.compile(r"^\s*console\.(log|debug|trace|dir|table)\(")),
    ("debugger statement", re.compile(r"^\s*debugger\s*;?\s*$")),
    ("breakpoint/pdb", re.compile(r"^\s*(breakpoint\(\)|import i?pdb|i?pdb\.set_trace\(\))")),
    ("var_dump/print_r/dd", re.compile(r"^\s*(var_dump|print_r|dd|dump)\(")),
    ("alert()", re.compile(r"^\s*alert\(")),
]
SLOP_RE = [
    ("elided-code placeholder",
     re.compile(r"(?i)(//|#|/\*|<!--)\s*\.{3}\s*(rest|existing|remaining|other|previous|same|more)"
                r"[\w\s]*(code|implementation|logic|unchanged|here|as before|stays)?|"
                r"(//|#)\s*(existing|rest of( the)?|unchanged) (code|implementation|file)")),
    ("AI chat text left in code",
     re.compile(r"(?i)\b(as an ai( language model)?|here'?s the (updated|complete|full|fixed|"
                r"modified|corrected) (code|version|file)|i (have|'ve) (updated|added|fixed|"
                r"removed|changed)|let me know if you|hope this helps|certainly!|sure! here)")),
    ("stub / not implemented",
     re.compile(r"(?i)(TODO:?\s*implement|not (yet )?implemented|raise NotImplementedError|"
                r"throw new Error\(['\"]not implemented|placeholder (logic|implementation)|"
                r"implement (this|me|later))")),
    ("placeholder value",
     re.compile(r"(?i)(your[-_ ]?(api[-_ ]?key|token|secret|password)[-_ ]?here|"
                r"example\.com/api|lorem ipsum|\bchangeme\b|\breplace[-_]?me\b|<your[-_ ][a-z_ -]+>)")),
    ("TODO/FIXME/HACK", re.compile(r"(//|#|/\*|<!--|\*)\s*(TODO|FIXME|HACK|XXX|BUG)\b")),
    ("swallowed error",
     re.compile(r"except(\s+Exception)?\s*:\s*(pass)?\s*$|catch\s*(\([^)]*\))?\s*\{\s*\}")),
    ("lint/type check disabled",
     re.compile(r"(eslint-disable(?!-next-line)|@ts-nocheck|@ts-ignore|# type:\s*ignore(?!\[)|# noqa\s*$"
                r"|# pylint:\s*disable=all)")),
]

ANY_DEBUG = _any([r for _, r in DEBUG_RE])
ANY_SLOP = _any([r for _, r in SLOP_RE])
CONFLICT_RE = re.compile(r"^(<{7}( |$)|={7}$|>{7}( |$))")

CODEISH = re.compile(
    r"^(\s*)(if|else|elif|for|while|return|const|let|var|def|class|import|from|function|"
    r"async|await|try|catch|except|finally|switch|case|break|continue|throw|raise|new|"
    r"public|private|protected|static|echo|print|console\.|self\.|this\.|\$\w+\s*=|"
    r"\w+(\.\w+)*\s*\(.*\)\s*;?$|\w+(\.\w+|\[[^\]]+\])*\s*[+\-*/]?=\s*[^=]|[}\])]\s*[;,)]?$|"
    r"<\/?[a-zA-Z][\w-]*(\s[^>]*)?>|\w+\s*:\s*[\w'\"\[{].*,$)")
NOT_CODE = re.compile(
    r"(?i)^(eslint|prettier|@ts-|type:|noqa|pylint|pragma|region|endregion|#region|"
    r"istanbul|c8 |webpackChunkName|jshint|global |exported |-\*-|!|todo|fixme|note|see |"
    r"https?://|copyright|license|spdx|@\w+)")


def run(cmd, cwd):
    try:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=60)
    except Exception:
        return None


def list_files(root):
    tracked = set()
    r = run(["git", "ls-files", "-z"], root)
    is_git = r is not None and r.returncode == 0
    if is_git:
        tracked = {p for p in r.stdout.split("\0") if p}
        r2 = run(["git", "ls-files", "-z", "--others", "--exclude-standard"], root)
        untracked = {p for p in (r2.stdout.split("\0") if r2 and r2.returncode == 0 else []) if p}
        files = sorted(tracked | untracked)
    else:
        files = []
        for dp, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if d not in SKIP_DIRS]
            for fn in fns:
                files.append(os.path.relpath(os.path.join(dp, fn), root).replace("\\", "/"))
        files.sort()
    return files, tracked, is_git


def in_skip_dir(rel):
    return any(part in SKIP_DIRS for part in rel.split("/")[:-1])


def read_text(path):
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return None
        with open(path, "rb") as f:
            data = f.read()
        if b"\0" in data[:8192]:
            return None
        return data.decode("utf-8", errors="replace")
    except OSError:
        return None


def is_minified(rel, text):
    if re.search(r"\.min\.(js|css)$|\.bundle\.js$|-[0-9a-f]{8,}\.(js|css)$", rel):
        return True
    lines = text.splitlines()[:50]
    return bool(lines) and sum(len(l) for l in lines) / len(lines) > 400


def mask(s):
    return re.sub(r"([A-Za-z0-9_\-+/]{4})[A-Za-z0-9_\-+/=]{6,}", r"\1****", s)


def comment_body(line, ext):
    s = line.strip()
    if ext in SLASH_COMMENT_EXT:
        for p in ("//", "/*", "*"):
            if s.startswith(p) and not s.startswith("*/"):
                return s[len(p):].strip().rstrip("*/").strip()
    if ext in HASH_COMMENT_EXT and s.startswith("#") and not s.startswith("#!"):
        return s.lstrip("#").strip()
    if ext in {".html", ".htm", ".vue", ".svelte", ".astro", ".php"} and s.startswith("<!--"):
        return s[4:].replace("-->", "").strip()
    return None


def looks_like_code(body):
    if not body or len(body) < 3 or NOT_CODE.match(body):
        return False
    if re.match(r"^[A-Z][a-z]+(\s+[a-z']+){3,}[.:]?$", body):  # an English sentence
        return False
    return bool(CODEISH.match(body))


def norm_line(line):
    s = line.strip()
    if not s or s in ("{", "}", "};", ")", ");", "]", "],", "});", "})", "end", "fi",
                      "done", "else:", "else {", "} else {", "try:", "pass", "return",
                      "break;", "</div>", "<div>"):
        return None
    if s.startswith(("//", "#", "*", "/*", "<!--", "import ", "from ", "require(", "using ")):
        return None
    return re.sub(r"\s+", " ", s)


def scan(root, maxn):
    files, tracked, is_git = list_files(root)
    rep = defaultdict(list)
    file_hashes = defaultdict(list)
    windows = defaultdict(list)  # hash -> [(file, line)]
    WIN = 5
    norm_cache = {}

    for rel in files:
        if in_skip_dir(rel):
            if rel in tracked and rel.split("/")[0] in {"node_modules", "dist", "build", ".next",
                                                         "__pycache__", "coverage", ".venv", "venv"}:
                rep["tracked_build"].append(rel)
            continue
        base = rel.rsplit("/", 1)[-1]
        low = base.lower()
        ext = os.path.splitext(low)[1]
        full = os.path.join(root, rel)

        # 1. agent files
        for pat in AGENT_RULE_FILES:
            if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(base, pat):
                rep["agent_rules"].append(rel)
                break
        else:
            if ext == ".md" and low not in KEEP_MD and "docs/" not in rel.lower():
                stem = os.path.splitext(base)[0]
                agentish = (stem.upper() == stem or "/" not in rel
                            or re.search(r"(?i)(^|/)\.?(ai|agents?|claude|codex|cursor|plans?|handoff)/", rel))
                if agentish and any(re.search(p, base) for p in AGENT_SCRATCH_PATTERNS):
                    rep["agent_scratch"].append(rel)

        # 2. stray + secret files
        for label, p in STRAY_PATTERNS:
            if re.search(p, rel) and not re.search(r"(?i)(^|/)(tests?|__tests__|spec)/", rel):
                rep["stray"].append(f"{rel}  ({label})")
                break
        if any(re.search(p, rel) for p in SECRET_FILES) and not SECRET_FILE_OK.search(rel):
            state = ("TRACKED IN GIT" if rel in tracked else "untracked (check .gitignore)") if is_git \
                else "no git repo here - check the deploy does not ship it"
            if TEST_PATH.search(rel):
                state += ", test fixture"
            rep["secret_files"].append(f"{rel}  [{state}]")

        text = read_text(full)
        if text is None:
            continue
        if len(text.strip()) >= 40:
            file_hashes[hashlib.sha1(text.encode()).hexdigest()].append(rel)
        in_test = bool(TEST_PATH.search(rel))
        lines = text.splitlines()
        minified = is_minified(rel, text)

        if base == "package.json":
            try:
                scripts = json.loads(text).get("scripts", {}) or {}
                for k in PKG_HOOKS:
                    if k in scripts:
                        rep["pkg_hooks"].append(f"{rel}: \"{k}\": {scripts[k][:160]}")
            except Exception:
                pass

        code_file = ext in CODE_EXT or base in ("Dockerfile", "Makefile")
        block = []
        for i, line in enumerate(lines, 1):
            if line.startswith("<<<<<<<") and CONFLICT_RE.match(line) and ext != ".md":
                rep["conflicts"].append(f"{rel}:{i}")
            if len(line) > 3000 and not minified and code_file:
                rep["suspicious"].append(("MED", "very long line (possible obfuscation)", f"{rel}:{i}", line[:80]))
            if len(line) > 2000:
                line = line[:2000]  # keeps regex time bounded on generated/minified lines
            hits = [(sev, label) for sev, label, rx in (SUSPICIOUS_RE if ANY_SUSPICIOUS.search(line) else ())
                    if rx.search(line) and not (minified and sev == "LOW")]
            if hits and PLACEHOLDER_VALUE.search(line):
                hits = [h for h in hits if h[1] not in SECRET_LABELS]
            if hits:
                sev = min((h[0] for h in hits), key=SEV_ORDER.get)
                # keep only the labels at the line's top severity, so one line = one entry
                labels = [l for sv, l in hits if sv == sev]
                all_labels = {l for _, l in hits}
                if "data sent to webhook/paste/tunnel host" in all_labels and \
                        ("reads secrets/env wholesale" in all_labels or EXFIL_DATA.search(line)):
                    sev, labels = "HIGH", ["secrets/user data sent to external host"]
                if in_test and sev == "HIGH":
                    sev = "MED"
                    labels[-1] += " (in test/fixture)"
                shown = line.strip()[:160]
                if any(l.split(" (")[0] in SECRET_LABELS for l in labels):
                    shown = mask(shown)
                rep["suspicious"].append((sev, "; ".join(labels), f"{rel}:{i}", shown))
            if not code_file or minified:
                continue
            for label, rx in (DEBUG_RE if ANY_DEBUG.search(line) else ()):
                if rx.search(line):
                    rep["debug"].append(f"{rel}:{i}  {label}")
            for label, rx in (SLOP_RE if ANY_SLOP.search(line) else ()):
                if rx.search(line):
                    rep["slop"].append((label, f"{rel}:{i}", line.strip()[:140]))
                    break
            body = comment_body(line, ext)
            if body is not None and (looks_like_code(body) or (block and re.fullmatch(r"[}\])]+[;,)]*", body))):
                block.append(i)
            else:
                if len(block) >= 2:
                    rep["commented_code"].append(f"{rel}:{block[0]}-{block[-1]}  ({len(block)} lines)")
                block = []
        if len(block) >= 2:
            rep["commented_code"].append(f"{rel}:{block[0]}-{block[-1]}  ({len(block)} lines)")

        # 5. code-block duplication
        if code_file and not minified and ext not in {".yaml", ".yml", ".toml", ".sql"}:
            seq = [(i, n) for i, n in ((i, norm_line(l)) for i, l in enumerate(lines, 1)) if n]
            norm_cache[rel] = seq
            for k in range(len(seq) - WIN + 1):
                chunk = "\n".join(n for _, n in seq[k:k + WIN])
                if len(chunk) < 150:
                    continue
                windows[hashlib.sha1(chunk.encode()).hexdigest()].append((rel, seq[k][0], seq[k + WIN - 1][0]))

    # duplicate files
    for h, fl in file_hashes.items():
        if len(fl) > 1:
            rep["dup_files"].append(", ".join(fl))

    # merge duplicated windows into ranges per file
    dup_lines = defaultdict(list)  # file -> [(start, end, partners)]
    for h, occ in windows.items():
        # >25 copies of the same 5 lines is generated/boilerplate code, not a refactor target
        if len(occ) < 2 or len(occ) > 25:
            continue
        for f, s, e in occ:
            partners = [f"{f2}:{s2}" for f2, s2, _ in occ[:6] if (f2, s2) != (f, s)][:5]
            dup_lines[f].append((s, e, partners))
    seen_pairs = set()
    for f, ranges in dup_lines.items():
        ranges.sort()
        cur = None
        for s, e, p in ranges:
            if cur and s <= cur[1] + 1:
                cur[1] = max(cur[1], e)
            else:
                if cur:
                    rep["dup_blocks"].append(cur)
                cur = [s, e, p, f]
        if cur:
            rep["dup_blocks"].append(cur)
    blocks = []
    for s, e, p, f in rep["dup_blocks"]:
        key = tuple(sorted([f"{f}:{s}"] + p[:1]))
        if key in seen_pairs:
            continue
        seen_pairs.add(key)
        blocks.append((e - s + 1, f"{f}:{s}-{e}", p[:4]))
    blocks.sort(reverse=True)
    rep["dup_blocks"] = blocks

    if is_git and ".gitignore" not in files:
        rep["secret_files"].insert(0, "(no .gitignore at repo root: .env, logs and build output can get committed)")
    rep["suspicious"].sort(key=lambda x: SEV_ORDER[x[0]])
    return rep, len(files), is_git


def render(rep, nfiles, is_git, maxn, root):
    out = [f"# Cleanup scan: {os.path.abspath(root)}",
           f"Scanned {nfiles} files ({'git-tracked + untracked, .gitignore respected' if is_git else 'no git repo, directory walk'}).",
           "Every item is a CANDIDATE. Read it before you change it.\n"]

    def section(title, items, fmt=lambda x: f"- {x}"):
        out.append(f"## {title} ({len(items)})")
        if not items:
            out.append("- none\n")
            return
        for it in items[:maxn]:
            out.append(fmt(it))
        if len(items) > maxn:
            out.append(f"- ... {len(items) - maxn} more (raise --max to see them)")
        out.append("")

    sus = rep["suspicious"]
    section("SECURITY: suspicious / malware-like patterns", sus,
            lambda x: f"- **{x[0]}** {x[1]} - `{x[2]}` - `{x[3]}`")
    section("SECURITY: secret / key files", rep["secret_files"])
    section("SECURITY: package install hooks (run code on npm install)", rep["pkg_hooks"])
    section("Merge-conflict markers", rep["conflicts"])
    section("AI-agent rule files (consolidate into one source of truth)", rep["agent_rules"])
    section("AI-agent scratch docs (plans/summaries/notes left behind)", rep["agent_scratch"])
    section("Stray files (backups, copies, logs, ad-hoc scripts)", rep["stray"])
    section("Build output / deps committed to git", rep["tracked_build"])
    section("Identical files", rep["dup_files"])
    section("Duplicated code blocks (>=5 meaningful lines, largest first)", rep["dup_blocks"],
            lambda x: f"- {x[1]} ({x[0]} lines) also at: {', '.join(x[2])}")
    section("Commented-out code blocks", rep["commented_code"])
    section("Debug leftovers", rep["debug"])
    section("AI slop / unfinished code markers", rep["slop"],
            lambda x: f"- {x[0]} - `{x[1]}` - `{x[2]}`")

    counts = {k: len(v) for k, v in rep.items()}
    high = sum(1 for s in sus if s[0] == "HIGH")
    out.insert(3, "**Summary:** " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
               + (f"\n\n**{high} HIGH-severity security hits. Review these first.**" if high else "") + "\n")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root", nargs="?", default=".")
    ap.add_argument("--json", help="also write full results as JSON here")
    ap.add_argument("--max", type=int, default=40, help="items shown per section")
    a = ap.parse_args()
    if not os.path.isdir(a.root):
        sys.exit(f"not a directory: {a.root}")
    rep, n, is_git = scan(a.root, a.max)
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    print(render(rep, n, is_git, a.max, a.root))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump({k: v for k, v in rep.items()}, f, indent=1, default=list)


if __name__ == "__main__":
    main()
