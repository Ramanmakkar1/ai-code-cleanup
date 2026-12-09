# Security and malware triage

Read this when `scan.py` reports security hits, or whenever code is going to a live server.
The aim is to judge each hit quickly and correctly: most hits are harmless, a few are
critical, and the critical ones usually look boring.

## Contents
1. How to judge a hit
2. Pattern guide (what each scanner label means)
3. Places malware hides that a line scan misses
4. Secrets
5. What to tell the user

## 1. How to judge a hit

Ask three questions:
1. **Does it run in production?** Test fixtures, docs and dev scripts matter less (but a dev
   script that runs on `npm install` *does* run everywhere).
2. **Where does the data come from and go to?** Decoded/remote input fed into
   `eval`/`exec`/shell is the core malware shape. Env vars, cookies or files sent to a
   third-party host is the core exfiltration shape.
3. **Does it belong?** Check `git log -p -S'<snippet>'` and `git blame`. Legit code arrives
   in a commit about that feature. Injected code shows up in a commit about something else,
   from an unfamiliar author, as one huge line, or appended after the file's real end.

Decode encoded payloads **statically** (`python -c "import base64;print(base64.b64decode('...'))"`
on the literal), and never execute the surrounding code.

## 2. Pattern guide

| Scanner label | Usually harmless when | Malicious when |
|---|---|---|
| eval/exec of decoded or remote data | almost never harmless in app code | `eval(atob(...))`, `exec(b64decode(...))`, `Function(fetch(...))`, PHP `eval(gzinflate(base64_decode(...)))` |
| download piped to shell | documented installer in README/Dockerfile from the official domain | in `postinstall`, app code, cron, or from an IP/paste/unknown domain |
| PHP webshell pattern | never | `eval($_POST[...])`, `system($_GET['cmd'])`, `assert($_REQUEST...)` |
| crypto-miner reference | security blocklists | any script tag/loader for it |
| reverse shell pattern | security tooling repos | anywhere in a web app |
| private key in source | test fixtures (`__fixtures__/tls/key.pem`), string handling code that strips PEM headers | a real key in deployed code or config |
| hard-coded credential | clearly fake/test tokens | real-looking key in any committed file. Treat as leaked |
| password/secret literal | UI strings, masked display, test data | real values in config or code |
| long base64/hex blob | inline images/fonts, source maps | blob that gets decoded and executed or written to disk |
| fromCharCode chain | none really | classic JS obfuscation of a URL or payload |
| hidden iframe / injected script | analytics noscript pixels (check vendor) | 0×0 iframe or `document.write(unescape(...))` to an unknown domain. Classic hacked-site injection |
| webhook/paste/tunnel host | the project's own documented alerting | sends env, cookies, form data, tokens, or files there |
| reads secrets/env wholesale | config loaders that pick named keys | `JSON.stringify(process.env)` sent anywhere, reading `~/.ssh`, `~/.aws`, browser `Login Data`/`Local State`, wallet files |
| disables TLS verification | local dev/test against self-signed certs | production HTTP clients |
| dynamic code execution / shell=True | build tooling, fixed strings | user input reaching it (that's injection, a bug even if not malware) |
| very long line | minified bundles under a vendor/dist path | a 5,000-char line in a hand-written source file |

## 3. Places to check by hand (line scans miss these)

- **`package.json` scripts**: `preinstall`/`install`/`postinstall`/`prepare` run on every
  `npm install`, including on the server. The scanner lists them; read each one.
- **Dependencies**: new or unfamiliar packages, typosquats (`reqeusts`, `lodahs`,
  `@types/node` lookalikes), a git/URL dependency instead of a registry version, a lockfile
  that changed without `package.json` changing. Run `npm audit` / `pip-audit` if available.
- **CI/CD and hooks**: `.github/workflows/*`, `.gitlab-ci.yml`, `.husky/`, `.git/hooks/`,
  `Dockerfile`, `docker-compose*.yml`, deploy scripts. Look for curl-to-shell steps, secrets
  echoed or sent out, new remote URLs, `pull_request_target` with checkout of PR code.
- **Server config and web root**: `.htaccess` (redirect injections, `auto_prepend_file`),
  `wp-config.php`, unexpected `.php` files in upload dirs, `index.php` with odd prepended code,
  `.user.ini`, cron entries.
- **HTML templates**: `<script src>` to domains the project doesn't use, inline scripts
  that create script tags dynamically, SEO spam links in hidden divs.
- **Minified "vendor" files committed by hand**: compare against the official release
  (hash or size) if one is in the repo rather than installed via package manager.
- **Files added by agents with execution rights**: new shell/ps1/bat scripts,
  scheduled-task or service definitions, changes to `~/.bashrc`-style files inside the repo.

## 4. Secrets

- A key in the repo, git history, a deployed bundle, or a public `.env` is **leaked**.
  Removing it from the current code is necessary but not enough: the user must rotate it.
  Say so plainly and name each key (by variable name, not value).
- Move values to environment variables and add a `.env.example` with placeholder values.
- Make sure `.gitignore` covers `.env*` (but not `.env.example`), key files and logs.
- If a secret is in git history and the repo is or will be public, tell the user that
  history rewriting (`git filter-repo`) plus rotation is required. Don't rewrite shared
  history yourself without explicit approval.
- Client-side bundles: anything in frontend code (including `NEXT_PUBLIC_*`, `VITE_*`) is
  public by design. Server secrets must never be referenced there.

## 5. What to tell the user

For each real finding: file:line, plain description ("this sends all environment variables
to a Discord webhook"), the commit/date it arrived, what it could have exposed, and the
action needed (remove, rotate X, check server logs, scan live server for the same file).
If the deployed server might already be running malicious code, say that first, before any
of the cleanup work.
