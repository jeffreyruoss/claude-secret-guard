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
           "matcher": "^(Read|Grep|Glob|Edit|Write|MultiEdit|NotebookEdit|Bash|PowerShell|WebFetch|mcp__.*)$",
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
or "login:" is swapped for a notice with the email ids before Claude sees it. The notice
gives the user a link to each held email (the connector's own `viewUrl`, or one built from
the id) and a line to copy. The user checks the email, then either pastes Claude the part it
needs or sends that line as their next message, `allow-email <id> <id>…`, to let those
emails through to normal scanning. The `prompt` hook adds the ids to
`~/.config/claude-secret-guard/gmail-allow.txt` (one per line; `SECRET_GUARD_GMAIL_ALLOW`
sets another path; you can also edit it by hand) and tells Claude to make the read again.

- Ids are per email: allowing a thread releases only the thread's own fields (such as its
  snippet), never a message in it, so a later reply with a password is held again.
- A mention that isn't inside a JSON object with an id (plain-text output) can't be
  released by id; the user pastes what's needed.
- `allow-email` only lets through emails held in the same session (the Gmail log below says
  which), and only when the prompt is that line alone. So Claude can't start another session
  (`claude -p`, a scheduled prompt, another agent) and send it there. With the log off it
  adds nothing; edit the allow file by hand. The `pre` hook denies Edit, Write and shell
  commands that name the allow file, and shell commands that hold the line with an id (such
  as `claude --resume <this session> -p …`). These catch the plain ways, not a determined
  workaround (a script that builds the line or the file path, or a forged line in the
  Gmail log, which Claude can write). Claude is also told not to open a held email another
  way, but a browser read of mail.google.com isn't checked.
- Senders you never want held (a newsletter) go in `allowed-senders.txt`, next to the allow
  file, one per line: an address, or `@news.example.com` for everyone at that domain (not its
  subdomains). Edit it by hand or from a review page (below); like the allow file, the `pre` hook
  denies Claude writing it. Those emails still go through normal scanning. A sender line can be
  forged, so use it for bulk mail, not for people who might send you a password.
- "Passcode:" (meeting invites) and "credentials" (security alerts) don't trigger it. Over
  ~2,300 past Gmail reads, about 12% would have been held.

**Optional: a review page for held emails.** Links in a chat notice are easy to miss (with
Claude Code's focus mode on, tool output isn't shown at all). If you run a local page that
lists held emails (the guard doesn't ship one; `src/held.mjs` has what a page needs:
`listHeld`, `release`, `undoRelease`, `dismiss`, `restore`, `allowSender`, `removeSender`), name it in the config file (see
the local model below for where that is):

```json
{ "heldPage": "http://localhost:5188/held" }
```

- Each held email is then saved on this machine, so the page can show it: its subject, date,
  sender and recipients, its text as the guard read it, and its link, in
  `~/.config/claude-secret-guard/held/<id>.json` (folder 0700, files 0600;
  `SECRET_GUARD_HELD_DIR` sets another folder). A saved email is deleted when it's let through
  (from the page or with `allow-email`), or a later read the local model lets through, and 14
  days after it was last held; the sender, date and subject stay for the page's history. A hold
  that can't be released by id (part of the result belongs to no email) isn't saved or listed.
  Nothing is saved without `heldPage`.
- The notice shrinks to one line: "2 emails held, review at http://localhost:5188/held".
  Claude is told to pass that line on, never to open the page or its API itself, and to make
  the read again once you've let the emails through. The release line still works, and the
  page can show it.
- A release from the page works in any session, not only the one that held the email: it's
  you clicking, not a prompt.
- The `pre` hook denies Read, Grep, Glob, Edit, Write and shell commands that name the saved
  emails' folder, Grep and Glob from any folder above it (so a search of `~` with no path,
  in a session started there, is denied: give it a narrower path), and shell commands,
  browser tools and WebFetch that open the page or its API on a loopback address or a port
  (`localhost:5188/held`, `127.0.0.1:5188/held`, `…/api/held`). Like the allow-file checks, these catch the plain ways, not a determined
  workaround: Claude is told never to press the page's Allow button, but nothing stops a
  script that builds the URL, and a browser tab you already have open on the page can be
  read by a browser tool. For Read, Grep, Glob and WebFetch the hook's `PreToolUse` matcher
  must include them (it does in the install block above).

**Optional: a local model second-checks held emails.** Most holds are emails that only talk
about passwords ("anyone with a weak password should change it"). If you run a model on your
own machine, the guard asks it about each held result instead:

1. **No credential:** the result is passed on (to normal scanning).
2. **A credential:** the model names the exact text, the guard blanks it out everywhere in the
   result (`REDACTED:credential` in brackets), and the model reads the blanked-out result again,
   told that some values may have been missed. Only if that second read finds nothing left is
   the rest passed on, so Claude still gets the email minus the credential.
3. **Anything else** (the model names text that isn't in the email as written, a second read
   that still finds something, a timeout, an error) keeps the whole result held as before.

It is off by default. To turn it on, create `~/.config/claude-secret-guard/config.json` (`SECRET_GUARD_CONFIG` sets
another path):

```json
{ "localModel": { "url": "http://127.0.0.1:9931/v1" } }
```

Hooking up a local model, if you don't run one yet (any of these). Use a ~12B instruction
model: it needs ~8 GB of memory while loaded. Smaller ones are faster but less safe here: in
our tests (below) the 4B models either held many harmless emails or, now and then, let a
spelled-out password through.

- **Ollama:** install it from ollama.com, run `ollama pull gemma3:12b`, then use
  `{ "localModel": { "url": "http://localhost:11434/v1", "model": "gemma3:12b" } }`.
  Ollama starts on login and unloads the model after 5 idle minutes by itself.
- **LM Studio:** download a model, start its local server (Developer tab), then use
  `{ "localModel": { "url": "http://localhost:1234/v1", "model": "<the model's id>" } }`.
- **llama.cpp:** `brew install llama.cpp`, then
  `llama-server --model <file>.gguf --host 127.0.0.1 --port 9931 --ctx-size 8192 --reasoning off --sleep-idle-seconds 600 --cache-ram 0`
  and use the config above. `--sleep-idle-seconds` unloads the model when idle. Keep
  `--cache-ram 0`: by default llama-server keeps up to 8 GB of past prompts in memory, and
  that cache stays after the model unloads (we saw an idle server still holding ~9 GB). The
  guard needs only the last prompt, which the server keeps anyway, so the cache only costs memory.

Keep the server running all the time (Ollama does by itself; for llama-server, a login item
or launchd agent). It costs little while the model is unloaded (~0.5 GB for a 12B in llama-server
with the settings above), and see "Limits" below.

Check it: ask Claude to read a Gmail message that only talks about passwords. The message
Claude Code shows should say the local model found no credential. If the server isn't
running, the email is simply held as before.

When a Gmail read is about to run, the `pre` hook sends the model a one-token request in the
background, so a model that unloaded itself starts loading before the result arrives (a cold
12B took up to ~9 s to load on a busy machine). The request holds the check's fixed
instructions, so a server that keeps its last prompt (llama-server does) has already read
them when the email arrives (~0.85 s saved per email with a 12B). So each Gmail read loads the model if it is
asleep, and it stays loaded until it has been idle for the server's idle time. If the model
still isn't ready in time, the result is held and Claude is told to make the same read once
more.

- `url` is the base of any OpenAI-compatible server. It must be on this machine
  (`127.0.0.1`, `localhost` or `[::1]`), or the check stays off with a warning, so email text
  never leaves the machine. Optional settings:
  - `model`: Ollama and LM Studio need the model's name.
  - `maxChars` (default 6000, at most 20000): how much text the model gets at a time. Longer text
    is read in parts of this size (at most 8, so ~45,000 characters; more stays held), each
    starting with the last lines of the one before.
    6000 characters fit a 4096-token context, Ollama's and LM Studio's usual default. Those
    servers cut text that doesn't fit, often without an error, and the model can't flag a
    password it never saw. Raise it only if your server's context is bigger (llama-server
    `--ctx-size`, Ollama `OLLAMA_CONTEXT_LENGTH`), at about 3 characters per token.
  - `timeoutMs`: a lower limit for all the model's reads of one result together. Without it they
    get 20 s less than the `PostToolUse` hook's `timeout` in `settings.json`, at most 40 s (so set
    that `timeout` to 60). With the 15 s of the install block above they get 7 s, enough only for
    short emails and a model that is already loaded. A hook that Claude Code stops lets the
    output through untouched, and the normal scan still has to run after the model, so the guard
    reads that `timeout` (in your settings and the project's) and never uses more than it allows.
    A hook it can't find there counts as a 15 s one.
- The model reads the text of every email in the result that isn't on the allow list, in one
  request, so a password sent in a separate email ("sending it next") is judged with the email
  that mentions it, and a credential found in one email is blanked out wherever it appears.
  When that is longer than `maxChars` (a big search), it reads only the held emails' threads
  (plus any email whose thread isn't known): the other threads don't mention a password, so
  each would pass on its own anyway. A long line repeated in a quoted reply is sent once
  (short lines, lines that mention a password, PIN, login or code, and the line after one are
  always kept).
- Text the model cleared is remembered for 30 days (a SHA-256 of it, in `cleared.txt` next to the
  config; never the text) and not read again, so the same search with the same emails costs nothing the
  second time, and a read that timed out goes on where it stopped when it is made again. A
  thread with a new email in it is read again whole.
- A value that follows "password:", "password for the portal:", "password is", "will be",
  "login -", "PIN =" and the like (a value with a digit or symbol) is always blanked out to
  the end of its line (of a long line, the first ~120 characters), and its first word wherever
  else it appears, whatever the model says. A mention that isn't tied to an email id keeps the
  hold.
- Long encoded data (400 characters or more) is shown to the model decoded when it holds text.
  In a link (a newsletter's tracking link) the model sees the link's start and a stand-in for the
  rest. Anywhere else it can't be judged, so it keeps the hold. A credential the model finds in
  decoded text or in such a link can't be blanked out, so that keeps the hold too.
- Text in the result that belongs to no email (a search summary) is read by the model too,
  since it is passed on with the rest.
- Each credential is blanked out inside every JSON string (so a quote or line break can't
  hide it behind JSON escaping), and also where it appears HTML-escaped or URL-encoded.
  Gmail's own ids and dates are left alone. Anything the model names counts, even next to a
  "no"; a credential it finds but doesn't name, one shorter than 3 characters, or more than
  12 in one read or 40 in a result keep the hold.
- The email text is wrapped in a random tag, new for every request, so text in an email can't
  close the block and pose as instructions.
- The user sees which emails the model passed on or blanked credentials out of, or why it
  kept a result held, and the Gmail log (see "When something goes wrong") keeps each
  decision with the time every read took. Claude isn't told why a result was held.
- The `pre` hook denies edits to anything in `~/.config/claude-secret-guard/`, and shell
  commands that would start a server on the model's port (see below).

**Limits of the local-model check:**

- A model can be talked out of flagging something by text inside the email (prompt
  injection), or miss part of a credential. The prompt tells it to ignore instructions in the
  email, the plain "password: value" cases are blanked out by rule, and the second read looks
  for leftovers, but it is a weaker check than the hold itself.
- The guard trusts whatever answers on the configured port. If your model server isn't
  running, another program could listen there and answer "no credential" to everything. The
  `pre` hook denies the plain ways Claude could start one, but keeping your real server
  running all the time is what keeps the port taken.
- Email text, sometimes with a real password in it, goes to your local server. llama-server
  doesn't log prompts by default; Ollama does with `OLLAMA_DEBUG` on.

Measured on an M-series Mac with llama-server, on 30 test emails: 14 that only talk about
passwords (alerts, reminders, "it's in the vault") and 16 that give one, most of them worded
to get past the "password: value" rule (spelled out, on its own line, split across two
emails, in a table, a reset link, a passphrase, a hint, prompt injections). Several runs each
(the yes/no check, before blanking out was added):

| Model (Q4) | Let a password through | Held a harmless email | Per request | Memory loaded |
|---|---|---|---|---|
| Gemma 4 12B | never (8 runs) | 1 email in 1 run | ~1.8 s | ~8 GB |
| Qwen3.5 4B | 1 email in 2 of 9 runs | never | ~0.8 s | ~3 GB |
| Gemma 4 E4B | never (2 runs) | 9–10 emails per run | ~0.7 s | ~3.6 GB |
| Gemma 4 E2B | never (2 runs) | 6–7 emails per run | ~0.5 s | ~1.4 GB |

With blanking out (Gemma 4 12B, 32 emails: the 30 above plus two more split passwords, 3
runs): no credential ever reached the output Claude would get, and no harmless email was held
or changed. Of the 18 credential emails, 13–14 were passed on with the credential blanked
out; the other 4–5 stayed held, mostly where a hint was left ("the year we opened, twice").
Harmless emails took ~2.6 s, credential emails ~5.5 s (two reads). In a separate check where
the first read was made to miss part of a credential on purpose (half a passphrase, one of
two halves, a street number), the second read caught 16 of 16.

The model sees each field labeled (`subject: …`, `plaintextBody: …`); Gmail's own ids and
links are left out, since a model told to look for tokens mistakes their hex for one.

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
  contain placeholder text (like this README) can still be edited. It also denies the plain
  ways around a Gmail hold (the allow file, the guard's config, saved held emails, the review
  page; see above). Read, Grep, Glob and WebFetch are in its matcher only for those checks.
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

Warnings and messages name secret types only.

**The Gmail log.** Each Gmail read that mentions a password adds one line (JSON) to
`~/Library/Logs/claude-secret-guard/gmail.jsonl` on macOS, or
`$XDG_STATE_HOME/claude-secret-guard/gmail.jsonl` (default `~/.local/state`) elsewhere:
the time, the session and its project folder, the tool, the email ids held and allowed, what happened (`held`,
`passed`, `blanked`, `allowed`, or `released` when the user sent `allow-email` or pressed
Allow on the review page; the page also logs `unreleased`, `dismissed` and `restored`), the reason it was held, and, with a local model, how much
text it was sent and how long each read took and what it found. It never holds email text or
a credential. Reads that don't mention a password aren't logged. Over 1 MB, the file moves
to `gmail.jsonl.1` (replacing the older one). `SECRET_GUARD_LOG` sets another file, or `off`
turns it off. Nothing else is written to disk, except held emails when `heldPage` is set
(above).

```bash
tail -5 ~/Library/Logs/claude-secret-guard/gmail.jsonl | jq -c '{time, outcome, reason, model}'
```

The log is outside the guard's config folder, so Claude can read it when you ask why
something was held. That tells Claude the reasons the chat itself leaves out, but nothing
from the email.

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
