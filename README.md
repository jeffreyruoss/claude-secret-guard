# Claude Secret Guard

Claude Code hooks that keep API keys, tokens, private keys, SSNs and card numbers out of
what Claude sees, and so out of what gets sent to Anthropic.

- **Tool output is redacted** before Claude reads it. `GITHUB_TOKEN=ghp_…` comes back as
  `GITHUB_TOKEN=[REDACTED:github-token]`. Covers Read, Bash (including grep/rg searches),
  WebFetch, subagents, MCP tools, and every other tool's text output.
- **Prompts with a secret are blocked** before they are sent, and so are prompts that
  `@`-mention a file holding one (mentioned files are attached without any tool call, so
  nothing else would catch them). The message names the kind of secret, never the value.
- **Placeholders can't be written back.** An Edit, Write, Bash command or MCP call that
  would put a `[REDACTED:…]` placeholder into a file or a command is denied, so a redacted
  `.env` doesn't get overwritten with fake values.

It is pattern matching, not a model: each hook call takes about 45–65 ms. It is a
backstop, not a fence. See [Limits](#limits).

## Requirements

- Claude Code (tested on 2.1.332)
- Node.js 18 or newer
- [gitleaks](https://github.com/gitleaks/gitleaks) 8.x, strongly recommended:
  `brew install gitleaks` (or a release binary on your `PATH`). Without it only the
  built-in patterns run, and the hook says so at the start of every session.

## Install

1. Clone the repo somewhere permanent:

   ```bash
   git clone https://github.com/jeffreyruoss/claude-secret-guard.git ~/claude-secret-guard
   cd ~/claude-secret-guard && npm test
   ```

2. Back up `~/.claude/settings.json`, then add these hooks to its `"hooks"` object.
   Replace `/path/to/claude-secret-guard` with the folder from step 1. If you already
   have hooks for an event, add these entries to that event's array; don't replace it.

   ```json
   {
     "hooks": {
       "SessionStart": [
         { "hooks": [{ "type": "command", "command": "node /path/to/claude-secret-guard/src/hook.mjs session", "timeout": 15 }] }
       ],
       "UserPromptSubmit": [
         { "hooks": [{ "type": "command", "command": "node /path/to/claude-secret-guard/src/hook.mjs prompt", "timeout": 15 }] }
       ],
       "PreToolUse": [
         {
           "matcher": "^(Edit|Write|MultiEdit|NotebookEdit|Bash|PowerShell|mcp__.*)$",
           "hooks": [{ "type": "command", "command": "node /path/to/claude-secret-guard/src/hook.mjs pre", "timeout": 15 }]
         }
       ],
       "PostToolUse": [
         {
           "matcher": "*",
           "hooks": [{ "type": "command", "command": "node /path/to/claude-secret-guard/src/hook.mjs post", "timeout": 15 }]
         }
       ]
     }
   }
   ```

   To use it in one project only, put the same block in that project's
   `.claude/settings.json` instead.

3. Start a new Claude Code session and check it works:

   ```bash
   npm run e2e   # runs real `claude -p` sessions against fake secrets; costs a few cents
   ```

   Or by hand: put a fake key in a file (`echo "token=ghp_$(openssl rand -hex 18)" > /tmp/t.txt`),
   ask Claude to read it, and Claude should report `[REDACTED:github-token]`.

If hooks fail with `node: command not found` (some desktop launches have a short `PATH`),
use the full path to `node` in the commands (`which node`).

## What it catches

**Built-in patterns** (always on, no dependencies):

| Type | Examples |
|---|---|
| Cloud and AI keys | AWS access keys and secret keys (including `aws` CLI JSON), GitHub tokens, Anthropic, OpenAI, Stripe, Slack tokens and webhooks, Google API keys |
| `url-password` | the password in `postgres://user:password@host` |
| `private-key` | PEM private key blocks, including ones inside JSON strings, split across lines of output, and cut-off ones |
| `ssn` | US Social Security numbers written `AAA-GG-SSSS` |
| `card-number` | Luhn-checked card numbers with a real issuer prefix and length. A bare digit run also needs a word like "card" just before it; published test cards (4242…) are ignored |
| `stripe-webhook-secret` | Stripe webhook signing secrets (`whsec_…`) |
| `betterstack-heartbeat` | the token in a Better Stack heartbeat ping URL, which anyone holding it can ping |
| `totp-secret` | authenticator-app (2FA) secrets: `otpauth://` QR-code URIs, and base32 values stored under a name like `totp_key`, `otp_secret` or WordPress's `_two_factor_totp_key` |
| `secret-header` | the value of a custom header named `X-…-Key`, `X-…-Token` or `X-…-Secret` in a curl command or a replayed request; it must hold letters and digits, so placeholders pass |

**gitleaks** adds its ~200 maintained rules: GitLab, npm, PyPI, SendGrid, Hugging Face,
DigitalOcean, Shopify, JWTs, generic `*_SECRET=` / `api_key:` assignments, and secrets
hidden in base64 (for example Kubernetes `Secret` manifests).

**Not caught, on purpose:** names, emails, phone numbers and street addresses (they are in
almost all real work and would be flagged constantly), and passwords written in prose
("the wifi password is bluefish42"). Patterns can't find those reliably, except in Gmail
(below).

**Gmail reads that mention a password are held whole.** People email logins in prose
("our login is team@example.org Wint3rHaze88"), so a Gmail MCP search, get, list, read,
fetch or download result that says "password", "passwd", "pwd", "pw:", "pass:", "login is"
or "login:" is swapped for a notice with the email ids before Claude sees it. The user
checks the email, then either pastes Claude the part it needs or adds the email's id to
`~/.config/claude-secret-guard/gmail-allow.txt` (one per line; `SECRET_GUARD_GMAIL_ALLOW`
sets another path) to let that email through to normal scanning.

- Ids are per email: allowing a thread releases only the thread's own fields (such as its
  snippet), never a message in it, so a later reply with a password is held again.
- A mention that isn't inside a JSON object with an id (plain-text output) can't be
  released by id; the user pastes what's needed.
- The `pre` hook denies Edit, Write and shell commands that name the allow file, so only
  the user releases a hold. Claude is also told not to open a held email another way, but
  a browser read of mail.google.com isn't checked.
- "Passcode:" (meeting invites) and "credentials" (security alerts) don't trigger it. Over
  ~2,300 past Gmail reads, about 12% would have been held.

**Left alone, on purpose:** the AWS access key id in a presigned URL's
`X-Amz-Credential=<key id>/<date>/<region>/<service>/aws4_request`. A key id is an
identifier, not a secret (the secret key is never in the URL), and a presigned URL only
works byte for byte, so redacting it broke uploads such as `curl -X PUT "<presigned URL>"`.
Key ids anywhere else (credentials files, env vars, `aws` CLI output) are still redacted,
so when the same key id is in both, the URL still shows it. In long outputs gitleaks'
generic rule also misfires on pieces of a URL's session token, so inside a whole presigned
URL (scheme to `X-Amz-Signature`) gitleaks findings are dropped; the built-in patterns
still apply there.

### Measured coverage

`node bench/coverage.mjs 20`: 27 kinds of generated fake secret in realistic context,
20 rounds each, plus 16 kinds of decoy (git SHAs, UUIDs, npm integrity hashes, epoch
timestamps, test cards, AWS example keys, `YOUR_API_KEY` placeholders, code that mentions
a PEM header, phone numbers, IPs, base64 image data, presigned S3 URLs…):

| | built-in only | gitleaks only | both (default) |
|---|---|---|---|
| fake secrets caught | 67% | 81% | 99.8% |
| decoys changed | 0 of 320 | 20 of 320 | 0 of 320 |

The 20 "gitleaks only" decoy hits are the key ids in presigned URLs, which gitleaks flags
and the hook then leaves alone (see above).

On ~3,000 ordinary project files (36 MB of code, docs, JSON and lock files) it flagged 16
values in 7 files. 14 were real-looking keys left in config, notes and build output; 2
were gitleaks generic-rule hits on non-secrets (an ID and a config name).

## Speed

Every call runs a fresh `node` process (~25 ms of that is Node starting) plus one
`gitleaks stdin` run. `node bench/latency.mjs`, on an Apple-silicon Mac:

| Tool output | p50 | p95 |
|---|---|---|
| Bash, 2 KB | 46 ms | 48 ms |
| Bash, 30 KB (Claude Code's output cap) | 52–57 ms | 54–68 ms |
| MCP, 5 KB | 46 ms | 50–53 ms |
| Read, 10 KB of code | 49 ms | 51 ms |
| Read, 60 KB of code | 159 ms | 165 ms |

Run as a Read hook over 305 real project files (median 3 KB, p95 44 KB): p50 46 ms,
p95 64 ms, p99 83 ms. gitleaks time grows with size and with how many keyword-like words
the text has; dense code is the slow case. Clean output gets no answer from the hook at
all, so Claude Code has nothing to apply.

## How it works

- **PostToolUse** (`hook.mjs post`) walks the tool's response, scans every string (skipping
  base64 image data), and returns the same structure with secrets replaced through
  `hookSpecificOutput.updatedToolOutput`. Keeping the structure matters: Claude Code
  silently ignores a replacement that doesn't match a built-in tool's output schema.
  It also tells Claude, through `additionalContext`, that the placeholders stand for real
  values and must not be written anywhere. The user sees a one-line `systemMessage`.
- **UserPromptSubmit** (`hook.mjs prompt`) scans the prompt and any `@file` it mentions
  (up to 2 MB each) and returns `decision: "block"` with a reason that names the types and
  where they are. Hooks can't edit a prompt, only block it. Background task and subagent
  reports also arrive as prompts; those are passed on with a warning instead, because
  their text was already sent to Anthropic in the agent's own context and blocking would
  only lose the report.
- **PreToolUse** (`hook.mjs pre`) denies a call that would add a placeholder: for Edit and
  MultiEdit, one in `new_string` that its `old_string` doesn't hold; for Write, one the file
  doesn't already hold; for NotebookEdit, Bash, PowerShell and MCP tools, any at all. Files that legitimately
  contain placeholder text (like this README) can still be edited.
- **SessionStart** (`hook.mjs session`) warns when gitleaks is missing.

gitleaks runs with its working directory set to this repo's `src/`, so a
`.gitleaks.toml` or `.gitleaksignore` in the project you're working on can't turn rules
off. Your own gitleaks config still applies through the `GITLEAKS_CONFIG` environment
variable, which is also how to allowlist a false positive from a gitleaks rule.

## When something goes wrong

The hooks **fail open**: if gitleaks takes longer than 3 seconds it runs again without
base64 decoding; if it errors, the built-in patterns still run. Either way you get a
warning. If the hook itself fails, the tool output goes
through unscanned and you get a warning. A broken scanner never blocks your session.

Warnings and messages name secret types only. Nothing is logged or written to disk.

## Limits

- **Hooks don't see everything that goes to Anthropic.** CLAUDE.md files and memory loaded
  at session start, pasted images, `@`-mentioned folders and MCP resources, and Claude's
  own replies don't pass through these hooks. Only a local API proxy in front of all
  traffic would cover those.
- **WebFetch** hands the page to a small Claude model to answer the fetch prompt before
  the hook runs. The hook keeps secrets out of the main conversation, not out of that step.
- **The tool still ran.** Redaction changes what Claude sees, not what the command did.
- **Telemetry**: Claude Code's OpenTelemetry spans and analytics record tool output before
  hooks run (per the hooks docs). If you export telemetry, that's outside this guard.
- **Patterns miss things**: prose passwords, unusual formats, secrets split across lines.
- **It isn't a defense against a hostile repo.** A project's own settings can add or
  disable hooks. It protects against accidental exposure.

Treat it as a backstop. Prevention comes first: `permissions.deny` rules for `.env`
and key files, secrets kept in a keychain or password manager instead of files, and the
Claude Code sandbox.

## Development

```bash
npm test            # unit tests, ReDoS timing tests, hook process tests
npm run bench       # latency and coverage
npm run e2e         # real `claude -p` sessions (needs a logged-in Claude Code)
node e2e/run.mjs --control   # same, with no hooks: every redaction case should FAIL
```

Rules for changes:

- **Never commit a real-looking secret**, not even a fake one. Tests generate values at run
  time and split known prefixes (`'gh' + 'p_'`), so the repo passes GitHub push protection
  and `gitleaks dir .`.
- **Every new pattern needs** a fake in `test/fakes.mjs`, a decoy if it could misfire, and
  a case in `test/redos.test.mjs`. Bounded quantifiers only, no nested repetition.
- **Never print, log or store a value.** Messages carry the type at most.

## License

MIT
