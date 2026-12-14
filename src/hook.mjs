#!/usr/bin/env node
// Claude Code hook entry point.
//
//   node hook.mjs post     PostToolUse: redact secrets in tool output before Claude sees it;
//                          hold Gmail reads that mention a password (optionally
//                          second-checked by a local model, see local-model.mjs)
//   node hook.mjs prompt   UserPromptSubmit: block a prompt that contains a secret, or
//                          @-mentions a file that does
//   node hook.mjs pre      PreToolUse: deny edits and commands that would write a placeholder,
//                          or touch the Gmail allow file or the guard's config
//   node hook.mjs session  SessionStart: warn when gitleaks is missing
//
// Reads the hook's JSON from stdin and prints the hook's JSON answer on stdout.
// It fails open: if anything goes wrong, the action goes ahead and the user sees a
// warning. Messages name secret types only, never values.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PLACEHOLDER_RE, countPlaceholders, describeCounts, findGitleaks, redactStrings } from './detect.mjs';
import { CONFIG_FILE, localModelConfig, screenText } from './local-model.mjs';

const NAME = 'secret-guard';

/** Every string slot in a JSON value, as [container, key] pairs, depth first.
 *  Iterative, so deeply nested MCP output can't overflow the stack. Skips image data:
 *  Read's { base64, type: 'image/…' } and Bash's stdout when isImage is set. */
function stringSlots(root) {
  const slots = [];
  const box = { root };
  const stack = [[box, 'root']];
  while (stack.length) {
    const [obj, key] = stack.pop();
    const v = obj[key];
    if (typeof v === 'string') { slots.push([obj, key]); continue; }
    if (!v || typeof v !== 'object') continue;
    const keys = Object.keys(v);
    for (let i = keys.length - 1; i >= 0; i--) {
      const k = keys[i];
      if (k === 'base64' && typeof v.type === 'string' && v.type.startsWith('image/')) continue;
      if (k === 'stdout' && v.isImage === true) continue;
      stack.push([v, k]);
    }
  }
  return { box, slots };
}

// Gmail reads that mention a password are held whole, not redacted: a password written in
// prose ("our login is marketing@… Xyz123") has no pattern to match. Claude gets a notice
// with the email ids instead, and the user checks the email. Calendar-style "Passcode:"
// lines are left alone on purpose; they'd hold most meeting invites. So is "credentials":
// it would have held 41 more of ~2,300 past Gmail reads, nearly all security alerts.
const GMAIL_READ_RE = /^mcp__.*gmail.*__(?:search|get|list|download|read|fetch|batch)_/i;
const PASSWORD_RE = /pass(?:word|wd)|\bpwd\b|\bpw\s*[:=]|\bpass\s*[:=]|\blog-?in\s*(?:is\b|[:=])/i;
const ALLOW_FILE = process.env.SECRET_GUARD_GMAIL_ALLOW
  || path.join(os.homedir(), '.config', 'claude-secret-guard', 'gmail-allow.txt');
const ID_RE = /^[0-9A-Za-z_-]{6,64}$/;
// Fields the Gmail connector fills in itself (never text from the sender).
const GMAIL_META_KEYS = new Set(['id', 'threadId', 'messageId', 'historyId', 'internalDate', 'labelIds', 'viewUrl', 'sizeEstimate', 'attachmentIds']);

/** Who each password mention belongs to: the innermost JSON object with an id around it.
 *  A message ({id, threadId}, or a draft's {messageId}) owns its own fields, so allowing a
 *  thread never releases a message in it, including replies that arrive later. A thread
 *  ({id} alone) owns only its own fields, such as a snippet. A mention in plain text, or in
 *  JSON with no id around it, belongs to no email: `unowned`, which no allow entry releases.
 *  `textOf` maps each id to all the text it owns and `ids` lists every id that owns text,
 *  for the optional local-model check. */
function mentionOwners(texts) {
  const owners = new Set();
  const parts = new Map();
  let unowned = false;
  for (const text of texts) {
    let root;
    try { root = JSON.parse(text); } catch { root = undefined; }
    if (!root || typeof root !== 'object') { if (PASSWORD_RE.test(text)) unowned = true; continue; }
    const stack = [[root, null, '']];
    while (stack.length) {
      const [node, owner, key] = stack.pop();
      if (typeof node === 'string') {
        // The text the model reads, labeled by field. Gmail's own ids and links are left out:
        // a model asked to look for tokens takes their hex for one.
        if (owner && !GMAIL_META_KEYS.has(key)) {
          if (!parts.has(owner)) parts.set(owner, []);
          parts.get(owner).push(key ? `${key}: ${node}` : node);
        }
        if (PASSWORD_RE.test(node)) { if (owner) owners.add(owner); else unowned = true; }
      } else if (Array.isArray(node)) {
        for (let i = node.length - 1; i >= 0; i--) stack.push([node[i], owner, key]);
      } else if (node && typeof node === 'object') {
        const own = node.messageId ?? node.id;
        const id = typeof own === 'string' && ID_RE.test(own) ? own : owner;
        const entries = Object.entries(node);
        for (let i = entries.length - 1; i >= 0; i--) stack.push([entries[i][1], id, entries[i][0]]);
      }
    }
  }
  const textOf = (id) => (parts.get(id) || []).join('\n');
  return { owners: [...owners], unowned, textOf, ids: [...parts.keys()] };
}

function allowedIds() {
  const read = readSmallFile(ALLOW_FILE);
  return new Set((read?.text || '').split(/\s+/).filter(Boolean));
}

/** Holds a Gmail read that mentions a password. Returns { hold } (the hook answer), or
 *  { note } (a message for the user) when the read goes on to normal scanning, or null. */
async function gmailCheck(input) {
  if (!GMAIL_READ_RE.test(input.tool_name || '')) return null;
  const { box, slots } = stringSlots(input.tool_response);
  const texts = slots.map(([o, k]) => o[k]);
  if (!texts.some((t) => PASSWORD_RE.test(t))) return null;
  const { owners, unowned, textOf, ids } = mentionOwners(texts);
  const allow = allowedIds();
  if (!unowned && owners.length && owners.every((id) => allow.has(id))) return null;
  const held = owners.filter((id) => !allow.has(id));
  const where = held.length ? `email id${held.length > 1 ? 's' : ''} ${held.join(', ')}` : 'an email in this result';
  // Optional second pass (off unless the user's config names a local model). A release
  // passes the whole result on, so the model sees the text of every email in it that isn't
  // allowed, not only the ones that mention a password: a password can sit in another email
  // ("sending it separately"). A mention with no email id is never sent or released.
  const cfg = localModelConfig();
  let modelNote = cfg.warning ? ` ${NAME}: ${cfg.warning}.` : '';
  if (cfg.endpoint && !unowned && held.length) {
    const text = ids.filter((id) => !allow.has(id)).map(textOf).join('\n\n-----\n\n');
    const r = await screenText(cfg, text);
    if (r.cleared) {
      return { note: `${NAME}: ${where} mention${held.length > 1 ? '' : 's'} a password, but the local model found no credential, so it was passed on.` };
    }
    modelNote = ` Kept held: ${r.reason}.`;
  }
  const release = unowned
    ? 'Part of this result is not tied to an email id, so it cannot be released by id: ask the user to ' +
      'paste you the part you need.'
    : `Once they have, only the user adds the id to ${ALLOW_FILE} (one per line) to let it through, or ` +
      'they paste you the part you need.';
  const notice =
    `[${NAME}: this Gmail result was held because ${where} mentions a password. You did not see ` +
    `its contents. Ask the user to check that email. ${release} Do not open these emails another ` +
    `way (browser, download, another tool) to get around the hold.]`;
  // Keep the response's shape: the first text slot carries the notice, the rest are emptied.
  let first = true;
  for (const [o, k] of slots) {
    if (k === 'type') continue;
    o[k] = first ? notice : '';
    first = false;
  }
  return {
    hold: {
      systemMessage: `${NAME}: held a ${input.tool_name.split('__').pop()} result that mentions a password (${where}).${modelNote}`,
      hookSpecificOutput: { hookEventName: 'PostToolUse', updatedToolOutput: box.root, additionalContext: notice },
    },
  };
}

/** Why this tool call is denied as a way around the Gmail hold, or null. Only the user
 *  changes the allow file and the guard's config (which can turn on the local-model
 *  release). Best effort: it catches the plain ways, not a determined workaround. */
function guardBypass(tool, ti, cwd) {
  const defaultDir = path.join(os.homedir(), '.config', 'claude-secret-guard');
  const files = [ALLOW_FILE, CONFIG_FILE].map((f) => path.resolve(f));
  const dirs = [defaultDir, ...files.map((f) => path.dirname(f))];
  if (/^(Edit|Write|MultiEdit|NotebookEdit)$/.test(tool)) {
    const target = ti.file_path || ti.notebook_path;
    if (typeof target !== 'string' || !target) return null;
    if (target.includes('gmail-allow')) return 'files';
    const abs = path.resolve(cwd || '.', target.replace(/^~(?=\/)/, os.homedir()));
    let real = abs;
    try { real = path.join(fs.realpathSync(path.dirname(abs)), path.basename(abs)); } catch { /* new folder */ }
    return files.includes(abs) || files.includes(real) || dirs.includes(path.dirname(real)) ? 'files' : null;
  }
  if (!/^(Bash|PowerShell)$/.test(tool) || typeof ti.command !== 'string') return null;
  const c = ti.command;
  if (/gmail-allow|SECRET_GUARD_/.test(c) || files.some((f) => c.includes(f))) return 'files';
  // The default folder, however the path is spelled (~/.config/…, cd ~/.config && cd …).
  if (/claude-secret-guard/.test(c) && /\.config|XDG_CONFIG/.test(c)) return 'files';
  // A stand-in "model" on the configured port could answer "no credential" to everything.
  // Words that start a listener, not ones that merely name a server (`grep … serve.sh`).
  const { port } = localModelConfig();
  if (port && new RegExp(`(?<![\\d.])${port}(?!\\d)`).test(c)
    && /listen|createServer|http\.server|SimpleHTTP|socat|\bnc\b|ncat|netcat|--port|(?:^|\s)-[pl]\s|\bPORT=|\bserve\s/i.test(c)) return 'port';
  return null;
}

async function postToolUse(input) {
  const gmail = await gmailCheck(input);
  if (gmail?.hold) return gmail.hold;
  const { box, slots } = stringSlots(input.tool_response);
  if (!slots.length) return gmail?.note ? { systemMessage: gmail.note } : null;
  const { strings: redacted, counts, warning } = redactStrings(slots.map(([o, k]) => o[k]));
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  const warn = [gmail?.note, warning && `${NAME}: ${warning}.`].filter(Boolean).join(' ') || null;
  if (!total) return warn ? { systemMessage: warn } : null;
  slots.forEach(([o, k], i) => { o[k] = redacted[i]; }); // tool_response is our own parsed copy
  const what = describeCounts(counts);
  return {
    systemMessage: [`${NAME}: redacted ${total} secret${total > 1 ? 's' : ''} from ${input.tool_name} output (${what}).`, warn].filter(Boolean).join(' '),
    hookSpecificOutput: {
      hookEventName: 'PostToolUse',
      updatedToolOutput: box.root,
      additionalContext:
        `${NAME} replaced ${total} secret value${total > 1 ? 's' : ''} in this tool output with ` +
        `[REDACTED:<type>] placeholders (${what}). The real values are still in place where the output ` +
        `came from. Never write a placeholder into a file, command or tool input: it would overwrite ` +
        `the real value. Edit around those lines, or ask the user to change them.`,
    },
  };
}

const MAX_FILE_BYTES = 2 * 1024 * 1024;

/** A regular file's text, or null (missing, not a file, too big). Never opens FIFOs or
 *  devices, which would block. */
function readSmallFile(file) {
  try {
    const st = fs.statSync(file);
    if (!st.isFile()) return null;
    if (st.size > MAX_FILE_BYTES) return { tooBig: true };
    return { text: fs.readFileSync(file, 'utf8') };
  } catch { return null; }
}

/** Files named with @ in the prompt. Claude Code attaches their contents directly,
 *  without any tool call, so PostToolUse never sees them. */
function mentionedFiles(prompt, cwd) {
  const files = [];
  for (const m of prompt.matchAll(/(?:^|\s)@("[^"\n]{1,500}"|[^\s"]{1,500})/g)) {
    const ref = m[1].replace(/^"|"$/g, '').replace(/[),.;:!?]+$/, '').replace(/#L\d+(?:-\d+)?$/, '');
    const file = path.resolve(cwd || '.', ref.startsWith('~/') ? path.join(os.homedir(), ref.slice(2)) : ref);
    const read = readSmallFile(file); // null: an agent, an MCP resource, a folder, or a typo
    if (read) files.push({ ref, ...read });
  }
  return files;
}

function userPromptSubmit(input) {
  if (typeof input.prompt !== 'string') return null;
  // Background task and agent reports are delivered into the session as prompts. Their
  // text came from this session's own agents, so anything in it was already sent to
  // Anthropic there; blocking would only lose the report. Warn instead.
  const delivery = input.prompt.trimStart().startsWith('<task-notification>');
  const mentions = delivery ? [] : mentionedFiles(input.prompt, input.cwd);
  const scanned = mentions.filter((m) => !m.tooBig);
  // One scan for all texts (one gitleaks run), counted per text for the message.
  const r = redactStrings([input.prompt, ...scanned.map((m) => m.text)]);
  const found = r.countsPer
    .map((c, i) => [describeCounts(c), i === 0 ? 'the prompt' : `@${scanned[i - 1].ref}`])
    .filter(([what]) => what)
    .map(([what, where]) => `${where} (${what})`);
  const notes = [
    r.warning && `${NAME}: ${r.warning}.`,
    ...mentions.filter((m) => m.tooBig).map((m) => `${NAME}: @${m.ref} is over 2 MB and was not scanned.`),
  ].filter(Boolean);
  if (delivery && found.length) {
    notes.unshift(`${NAME}: a background task's report contains secrets (${describeCounts(r.counts)}). It was passed on, not blocked.`);
  }
  if (delivery || !found.length) return notes.length ? { systemMessage: notes.join(' ') } : null;
  const inFiles = found.some((f) => f.startsWith('@'));
  return {
    decision: 'block',
    reason:
      `${NAME} blocked this prompt because of secrets in ${found.join(' and ')}. It was not sent. ` +
      (inFiles ? `Files mentioned with @ are attached without redaction: ask Claude to read the file instead, and its output will be redacted. ` : '') +
      `Remove any secret from the prompt itself; point Claude at an environment variable or a file instead.`,
    hookSpecificOutput: { hookEventName: 'UserPromptSubmit', suppressOriginalPrompt: true },
  };
}

function placeholderCounts(text) {
  const counts = new Map();
  if (typeof text === 'string') for (const p of text.match(PLACEHOLDER_RE) || []) counts.set(p, (counts.get(p) || 0) + 1);
  return counts;
}

/** Placeholders in `after` beyond what `before` already holds, per placeholder. */
function added(after, before) {
  const was = placeholderCounts(before);
  let n = 0;
  for (const [p, c] of placeholderCounts(after)) n += Math.max(0, c - (was.get(p) || 0));
  return n;
}

function fileText(file, cwd) {
  if (typeof file !== 'string' || !file) return '';
  return readSmallFile(path.resolve(cwd || '.', file))?.text || '';
}

/** How many placeholders the call adds. Text that already contains placeholders (docs,
 *  this project's own tests) can still be edited as long as no new ones appear. */
function placeholdersAdded(tool, ti, cwd) {
  switch (tool) {
    case 'Edit':
      return added(ti.new_string, ti.old_string);
    case 'MultiEdit':
      return (ti.edits || []).reduce((n, e) => n + added(e?.new_string, e?.old_string), 0);
    case 'Write':
      return added(ti.content, fileText(ti.file_path, cwd));
    default:
      // NotebookEdit, Bash, PowerShell and MCP tools: any placeholder in the input is a
      // fake value about to be written or used.
      return stringSlots(ti).slots.reduce((n, [o, k]) => n + countPlaceholders(o[k]), 0);
  }
}

function preToolUse(input) {
  const tool = input.tool_name || '';
  const ti = input.tool_input || {};
  const bypass = guardBypass(tool, ti, input.cwd);
  if (bypass) {
    return {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: bypass === 'port'
          ? `${NAME}: this command would start a server on the port the guard asks its local model on, ` +
            `which could release held Gmail results. Ask the user to start the model server themselves.`
          : `${NAME}: only the user edits the Gmail allow file and the guard's config. Ask them to check ` +
            `the held email and add its id themselves, or to paste you the part you need.`,
      },
    };
  }
  if (placeholdersAdded(tool, ti, input.cwd) <= 0) return null;
  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason:
        `${NAME}: this ${tool} input contains a [REDACTED:<type>] placeholder. It stands for a real ` +
        `secret that was hidden from you, so writing or running it would replace or misuse the real ` +
        `value. Leave the lines that hold the secret unchanged and edit around them, reference the ` +
        `secret through its environment variable or file, or ask the user to make this change.`,
    },
  };
}

function sessionStart() {
  if (findGitleaks()) return null;
  return {
    systemMessage:
      `${NAME}: gitleaks is not installed, so only the built-in patterns run (major cloud and AI ` +
      `provider keys, private keys, SSNs, card numbers). Install it for ~200 more rules: brew install gitleaks`,
  };
}

const HANDLERS = { post: postToolUse, prompt: userPromptSubmit, pre: preToolUse, session: sessionStart };

// Async on purpose: a synchronous read of fd 0 can block for good when stdin is a socket.
async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

async function main() {
  const handler = HANDLERS[process.argv[2]];
  if (!handler) {
    process.stderr.write(`usage: hook.mjs ${Object.keys(HANDLERS).join('|')}\n`);
    process.exit(1);
  }
  let answer;
  try {
    answer = await handler(JSON.parse(await readStdin()));
  } catch (e) {
    // Error messages can quote their input (JSON.parse does), so report the type only.
    answer = { systemMessage: `${NAME}: hook failed (${e?.name || 'error'}); this step went ahead unscanned.` };
  }
  if (answer) process.stdout.write(JSON.stringify(answer));
}

main();
