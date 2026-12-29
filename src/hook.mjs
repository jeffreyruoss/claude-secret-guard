#!/usr/bin/env node
// Claude Code hook entry point.
//
//   node hook.mjs post     PostToolUse: redact secrets in tool output before Claude sees it;
//                          hold Gmail reads that mention a password (optionally
//                          second-checked by a local model, see local-model.mjs)
//   node hook.mjs prompt   UserPromptSubmit: block a prompt that contains a secret, or
//                          @-mentions a file that does; "allow-email <id>" releases a hold
//   node hook.mjs pre      PreToolUse: deny edits and commands that would write a placeholder,
//                          touch the Gmail allow file or the guard's config, read the saved
//                          held emails (held.mjs), open the held-email review page, or pass
//                          on the release phrase
//   node hook.mjs session  SessionStart: warn when gitleaks is missing
//
// Reads the hook's JSON from stdin and prints the hook's JSON answer on stdout.
// It fails open: if anything goes wrong, the action goes ahead and the user sees a
// warning. Messages name secret types only, never values.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PLACEHOLDER_RE, countPlaceholders, describeCounts, findGitleaks, redactStrings } from './detect.mjs';
import { CONFIG_FILE, blankOut, dropRepeats, localModelConfig, recheckText, screenText, spellings, wake } from './local-model.mjs';
import { heldIn, logEvent } from './log.mjs';
import {
  ALLOW_FILE, GMAIL_META_KEYS, GMAIL_URL_RE, HELD_DIR, ID_RE, PASSWORD_RE,
  addToAllowList, allowedIds, allowedSenders, emailRecords, forget, heldPage, readSmallFile, saveHeld, senderEntry,
} from './held.mjs';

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
// What counts as a mention is PASSWORD_RE (held.mjs, shared with the review page).
const GMAIL_READ_RE = /^mcp__.*gmail.*__(?:search|get|list|download|read|fetch|batch)_/i;
// The user lets held emails through by sending "allow-email <id> …" as a prompt (see
// allowFromPrompt). It only releases ids this same session held, so Claude can't start a
// new session (`claude -p`) to send it, and the pre hook denies shell commands that hold the
// line with an id (`claude --resume <this session> -p …`).
const ALLOW_CMD = 'allow-email';
const ALLOW_PROMPT_RE = /^\s*allow-email((?:[\s,]+[0-9A-Za-z_-]{6,64})+)[\s,]*$/i;
// The line with an id in it (an id has a digit), in a shell command. Mentions of the phrase
// alone (a grep, a commit message) pass.
const RELEASE_RE = /allow-email[\s,'"]+(?=[0-9A-Za-z_-]*\d)[0-9A-Za-z_-]{6,64}/i;
// A run this long is encoded data (a newsletter's tracking link, base64 and the like). The model
// gets what it decodes to when that is text, and for a link its start and a stand-in. The stand-in
// has a digit, so "password: <run>" still counts as a value (VALUE_RE). A credential found in
// either isn't in the email as written, so that email stays held. Any other run can't be judged,
// and keeps the hold (UNREADABLE), except a line of dashes or the like.
const UNREADABLE = '[unreadable-data-0]';
const ENCODED_RE = /[A-Za-z0-9+/_-]{400,}={0,2}/g;
function decoded(run, at, whole) {
  const tries = [0, 1, 2, 3].map((i) => Buffer.from(run.slice(i), 'base64'));
  if (/^[0-9a-f]+$/i.test(run)) tries.push(Buffer.from(run, 'hex'));
  for (const bytes of tries) {
    const text = bytes.toString('utf8');
    const odd = (text.match(/[^\x20-\x7e\s]/g) || []).length;
    if (odd < text.length * 0.1 || PASSWORD_RE.test(text)) return ` [encoded text: ${text}] `;
  }
  if (/^[-_+/=]+$/.test(run)) return run.slice(0, 40);
  // In a link: "://" earlier in the same word.
  const word = whole.slice(Math.max(0, at - 4000), at).split(/[\s<>"']/).pop();
  return /https?:\/\//i.test(word) ? `${run.slice(0, 60)}[encoded-data-0]` : UNREADABLE;
}
const readable = (s) => {
  try { return s.replace(ENCODED_RE, decoded); } catch { return UNREADABLE; } // a run of millions of characters
};
// The field name in front of an email body's first line, left out when lines are compared
// (dropRepeats), so that line still matches its quoted copy in a reply.
const BODY_LABEL = /^(?:plaintextBody|htmlBody|body|snippet|text|content): /;

/** Who each password mention belongs to: the innermost JSON object with an id around it.
 *  A message ({id, threadId}, or a draft's {messageId}) owns its own fields, so allowing a
 *  thread never releases a message in it, including replies that arrive later. A thread
 *  ({id} alone) owns only its own fields, such as a snippet. A mention in plain text, or in
 *  JSON with no id around it, belongs to no email: `unowned`, which no allow entry releases.
 *  For the optional local model: `textOf(id)` is all the text an id owns ("field: value"
 *  lines), `ids` lists every id
 *  that owns text, `groupOf(id)` is the conversation (thread) it belongs to, `free` is the
 *  text no id owns, and `sendersOf(id)` is who it is from. */
function mentionOwners(texts) {
  const owners = new Set();
  const parts = new Map(); // id → [[field, text]]
  const urls = new Map();
  const groups = new Map(); // id → its thread's id
  const known = new Set(); // ids whose thread is known for sure
  const senders = new Map(); // id → its sender field
  const free = [];
  let unowned = false;
  for (const text of texts) {
    let root;
    try { root = JSON.parse(text); } catch { root = undefined; }
    if (!root || typeof root !== 'object') {
      if (PASSWORD_RE.test(text)) unowned = true;
      free.push(['', text]);
      continue;
    }
    const stack = [[root, null, '']];
    while (stack.length) {
      const [node, owner, key] = stack.pop();
      if (typeof node === 'string') {
        // The text the model reads, labeled by field. Gmail's own ids and links are left out:
        // a model asked to look for tokens takes their hex for one.
        if (!GMAIL_META_KEYS.has(key)) {
          if (!owner) free.push([key, node]);
          else {
            if (!parts.has(owner)) parts.set(owner, []);
            parts.get(owner).push([key, node]);
          }
        }
        if (PASSWORD_RE.test(node)) { if (owner) owners.add(owner); else unowned = true; }
      } else if (Array.isArray(node)) {
        if (GMAIL_META_KEYS.has(key)) continue;
        for (let i = node.length - 1; i >= 0; i--) stack.push([node[i], owner, key]);
      } else if (node && typeof node === 'object') {
        const own = node.messageId ?? node.id;
        const id = typeof own === 'string' && ID_RE.test(own) ? own : owner;
        if (id !== owner && !urls.has(id) && typeof node.viewUrl === 'string' && GMAIL_URL_RE.test(node.viewUrl)) urls.set(id, node.viewUrl);
        // Two different senders under one id: neither counts.
        const from = node.sender ?? node.from;
        if (id && from !== undefined && typeof own === 'string') senders.set(id, senders.has(id) && senders.get(id) !== from ? null : from);
        // A message names its thread; a thread, or anything nested in one, belongs to it.
        // An object is a thread if it lists messages or sits in a "threads" list. A message with
        // no thread named anywhere is related to every thread (see gmailCheck).
        if (id && !groups.has(id)) {
          const thread = typeof node.threadId === 'string' && ID_RE.test(node.threadId) ? node.threadId : null;
          const isThread = Array.isArray(node.messages) || typeof node.messageCount === 'number' || key === 'threads';
          const parent = owner && id !== owner ? owner : null;
          groups.set(id, thread || (parent ? groups.get(parent) : null) || id);
          if (thread || isThread || (parent && known.has(parent))) known.add(id);
        }
        const entries = Object.entries(node);
        for (let i = entries.length - 1; i >= 0; i--) stack.push([entries[i][1], id, entries[i][0]]);
      }
    }
  }
  const lines = (list) => list.map(([k, v]) => (k ? `${k}: ${readable(v)}` : readable(v))).join('\n');
  const texted = new Map();
  const textOf = (id) => {
    if (!texted.has(id)) texted.set(id, lines(parts.get(id) || []));
    return texted.get(id);
  };
  const linkOf = (id) => urls.get(id) || `https://mail.google.com/mail/u/0/#all/${id}`;
  return {
    owners: [...owners], unowned, textOf, linkOf, ids: [...parts.keys()],
    groupOf: (id) => groups.get(id) || id, knownThread: (id) => known.has(id), free: () => lines(free),
    // A thread's own fields (a snippet) count as from everyone in it.
    sendersOf: (id) => (senders.has(id) ? [senders.get(id)] : [...senders].filter(([m]) => groups.get(m) === id).map(([, from]) => from)),
  };
}

/** Calls fn(string, key) on every string in a slot (its JSON leaves when it is JSON, else the
 *  slot itself) except Gmail's own ids and links, and puts back what fn returns. */
function eachText(slots, fn) {
  for (const [o, k] of slots) {
    let root;
    try { root = JSON.parse(o[k]); } catch { root = undefined; }
    if (!root || typeof root !== 'object') { o[k] = fn(o[k], k); continue; }
    const box = { root };
    const stack = [[box, 'root']];
    while (stack.length) {
      const [obj, key] = stack.pop();
      const v = obj[key];
      if (typeof v === 'string') { if (!GMAIL_META_KEYS.has(key)) obj[key] = fn(v, key); }
      else if (v && typeof v === 'object' && !GMAIL_META_KEYS.has(key)) for (const kk of Object.keys(v)) stack.push([v, kk]);
    }
    o[k] = JSON.stringify(box.root);
  }
}

/** Blanks the values out of every string in the result, inside JSON text too (an escaped
 *  quote or newline would hide a value from a plain search of the raw text). Gmail's ids and
 *  links are left alone, so emails keep their ids. Returns how many were blanked out, and
 *  whether every value was found inside a single string (one the model read across a field
 *  boundary is in none, and can't be blanked out). */
function blankSlots(slots, values) {
  let total = 0;
  const found = new Set();
  eachText(slots, (s) => { const { out, n } = blankOut(s, values, found); total += n; return out; });
  // A value inside a longer one is blanked out with it.
  const covered = (v) => found.has(v) || [...found].some((w) => w.includes(v));
  return { n: total, all: values.every(covered) };
}

/** True if any value is still in a string Claude would read. */
function stillThere(slots, values) {
  let left = false;
  eachText(slots, (s) => { if (values.some((v) => spellings(v).some((f) => s.includes(f)))) left = true; return s; });
  return left;
}

/** Holds a Gmail read that mentions a password. Returns { hold } (the hook answer), or
 *  { note } (a message for the user) when the read goes on to normal scanning, or null. */
async function gmailCheck(input) {
  if (!GMAIL_READ_RE.test(input.tool_name || '')) return null;
  const { box, slots } = stringSlots(input.tool_response);
  const texts = slots.map(([o, k]) => o[k]);
  if (!texts.some((t) => PASSWORD_RE.test(t))) return null;
  const mentions = mentionOwners(texts);
  const { owners, unowned } = mentions;
  // Let through by the user: the email itself, or everything from its sender.
  const allow = allowedIds();
  const okSenders = allowedSenders();
  if (okSenders.length) {
    for (const id of mentions.ids) {
      const from = mentions.sendersOf(id);
      if (from.length && from.every((f) => senderEntry(f, okSenders))) allow.add(id);
    }
  }
  const held = owners.filter((id) => !allow.has(id));
  const tool = (input.tool_name || '').split('__').pop();
  // What the log records (log.mjs): ids, sizes, timings and reasons, never email text. The
  // project folder lets the review page give the resume command of the session that held it.
  const entry = { session: input.session_id, cwd: input.cwd, tool, held, allowed: owners.filter((id) => allow.has(id)) };
  if (!unowned && owners.length && !held.length) {
    logEvent({ ...entry, outcome: 'allowed' });
    return null;
  }
  const where = held.length ? `email id${held.length > 1 ? 's' : ''} ${held.join(', ')}` : 'an email in this result';
  const mention = `${where} mention${held.length > 1 ? '' : 's'} a password`;
  // Optional second pass (off unless the user's config names a local model). A release
  // passes the whole result on, so the model reads every email in it that isn't allowed, plus
  // any text no email owns: a password can sit in another email ("sending it separately").
  // When that is too long for one read, it reads only the held emails' conversations
  // (threads), where such a password most often is; the other threads (a search) don't
  // mention a password, so each would pass on its own anyway. An email whose thread isn't
  // known for sure counts as part of the held threads. Lines repeated in quoted replies are
  // read once (dropRepeats), so long threads fit more often.
  const cfg = localModelConfig();
  const threads = new Set(held.map(mentions.groupOf));
  const inHeld = (m, id) => threads.has(m.groupOf(id)) || !m.knownThread(id);
  const related = (m) => m.ids.filter((id) => !allow.has(id) && inHeld(m, id));
  const joined = (m, ids) => dropRepeats([...ids.map((id) => m.textOf(id)), m.free()]
    .filter(Boolean).join('\n\n-----\n\n'), BODY_LABEL);
  const textFor = (m) => {
    // Other threads with unreadable data are left out: the model can't read them either way.
    const all = joined(m, m.ids.filter((id) => !allow.has(id) && (inHeld(m, id) || !m.textOf(id).includes(UNREADABLE))));
    return all.length <= cfg.maxChars ? all : joined(m, related(m));
  };
  let modelNote = cfg.warning ? ` ${NAME}: ${cfg.warning}.` : '';
  let reason = unowned ? 'part of the result is not tied to an email id' : 'it mentions a password';
  let timedOut = false;
  if (!cfg.endpoint) entry.model = cfg.warning ? `off: ${cfg.warning}` : 'off';
  else if (unowned || !held.length) entry.model = 'not asked: part of the result is not tied to an email id';
  else if (mentions.free().includes(UNREADABLE) || related(mentions).some((id) => mentions.textOf(id).includes(UNREADABLE))) {
    entry.model = 'not asked: encoded data';
    reason = 'it has encoded data the local model can\'t read';
    modelNote = ` Kept held: ${reason}.`;
  } else {
    const deadline = AbortSignal.timeout(cfg.timeoutMs); // both reads share it
    // Each read, timed for the log.
    const reads = entry.model = [];
    const timed = async (step, run) => {
      const started = Date.now();
      const r = await run();
      reads.push({ step, ms: Date.now() - started, result: r.cleared ? 'no credential' : r.values ? `named ${r.values.length}` : r.reason });
      return r;
    };
    const text = textFor(mentions);
    entry.chars = text.length;
    const r = await timed('first read', () => screenText(cfg, text, deadline));
    if (r.cleared) {
      logEvent({ ...entry, outcome: 'passed' });
      forget(held); // an earlier hold's saved text, now let through
      return { note: `${NAME}: ${mention}, but the local model found no credential, so it was passed on.` };
    }
    reason = r.reason;
    if (r.values) {
      // Blank the credentials out of every string in the result, then have the model read
      // what Claude would get. Any credential still there, or any doubt, keeps it held.
      const { n, all } = blankSlots(slots, r.values);
      const after = mentionOwners(slots.map(([o, k]) => o[k]));
      // Also as the model reads it: a copy inside encoded text, or the rest of a link whose
      // start was blanked out, isn't in the raw strings as the value.
      const left = textFor(after);
      const check = !all ? { reason: 'a credential the local model named could not be blanked out' }
        : after.unowned || stillThere(slots, r.values) || left.includes(UNREADABLE) || r.values.some((v) => left.includes(v))
          ? { reason: 'a credential was still there after blanking out' }
          : await timed('second read', () => recheckText(cfg, left, deadline));
      if (check.cleared) {
        logEvent({ ...entry, outcome: 'blanked', blanked: n });
        forget(held); // the saved text still has the credential the model blanked out
        return {
          note: `${NAME}: ${mention}; the local model found ${n === 1 ? 'a credential' : `${n} credentials`} and blanked ${n === 1 ? 'it' : 'them'} out, so the rest was passed on.`,
          redacted: { box, slots, n },
        };
      }
      reason = check.reason;
    }
    timedOut = /timed out/.test(reason);
    if (timedOut) reason += ` after ${(reads.reduce((s, x) => s + x.ms, 0) / 1000).toFixed(1)} s`;
    modelNote = ` Kept held: ${reason}.`;
  }
  const releasable = !unowned && held.length > 0;
  // A hold that can't be released by id is marked, so the review page leaves it out.
  logEvent({ ...entry, outcome: 'held', reason, ...(releasable ? {} : { releasable: false }) });
  // With a review page configured, the held emails are saved for it and the notice is one line
  // that points there; without one (or if saving fails), it carries links and the release line.
  const page = releasable ? heldPage() : null;
  const saved = page && saveHeld(emailRecords(texts, held, mentions.linkOf, mentions.groupOf), { session: input.session_id, cwd: input.cwd });
  const pageLine = `${held.length} email${held.length > 1 ? 's' : ''} held, review at ${page}`;
  const links = held.map(mentions.linkOf).join(' ');
  const allowLine = `${ALLOW_CMD} ${held.join(' ')}`;
  const release = saved
    ? `In your final reply, tell the user in one line: "${pageLine}". Only the user lets held emails through, ` +
      'on that page: never open that page or its API, or press its buttons, yourself (browser, curl or any ' +
      'other way). Once they have, make the same read again.'
    : releasable
      ? `Give the user ${held.length > 1 ? 'these links' : 'this link'} to check it: ${links} . Once they have, ` +
        `only the user can let it through, by sending "${allowLine}" as their next message (you cannot), ` +
        'or they paste you the part you need. Give them that exact line to copy.'
      : 'Part of this result is not tied to an email id, so it cannot be released by id: ask the user to ' +
        'paste you the part you need.';
  const notice =
    `[${NAME}: this Gmail result was held because ${where} mentions a password. You did not see ` +
    `its contents. ${timedOut ? 'The local model that screens these emails did not answer in time (it may ' +
      'have been loading): make the same read once more in a few seconds, which may let it through. If it is held again, ' : ''}` +
    `${release} Do not open these emails another ` +
    `way (browser, download, another tool) to get around the hold.]`;
  const userHow = releasable
    ? ` Check ${held.length > 1 ? 'them' : 'it'}: ${links} . To let ${held.length > 1 ? 'them' : 'it'} through, send: ${allowLine}`
    : '';
  // Keep the response's shape: the first text slot carries the notice, the rest are emptied.
  let first = true;
  for (const [o, k] of slots) {
    if (k === 'type') continue;
    o[k] = first ? notice : '';
    first = false;
  }
  return {
    hold: {
      systemMessage: saved
        ? `${NAME}: ${pageLine}${cfg.warning ? ` (${cfg.warning})` : ''}`
        : `${NAME}: held a ${tool} result that mentions a password (${where}).${modelNote}${userHow}`,
      hookSpecificOutput: { hookEventName: 'PostToolUse', updatedToolOutput: box.root, additionalContext: notice },
    },
  };
}

/** The review page and its API as a tool input might spell them: `/api/held` after a host or
 *  port, or the configured page URL with or without its scheme. */
function namesHeldPage(s) {
  if (/(?:\/\/|localhost|127\.0\.0\.1|\[::1\]|:\d{2,5})[^\s'"`]{0,200}\/api\/held/i.test(s)) return true;
  // The page on a loopback host or any host with a port, however spelled (127.0.0.1, [::1],
  // a LAN name, //held).
  if (/(?:localhost|127\.\d+\.\d+\.\d+|\[[0-9a-f:.]*\]|:\d{2,5})(?:\/[^\s'"`/]*){0,10}?\/+held(?![\w.-])/i.test(s)) return true;
  const page = heldPage();
  if (!page) return false;
  const u = new URL(page);
  const at = u.host + u.pathname.replace(/\/+$/, '');
  for (let i = s.indexOf(at); i >= 0; i = s.indexOf(at, i + 1)) if (!/[\w.-]/.test(s[i + at.length] || '')) return true;
  return false;
}

/** Why this tool call is denied as a way around the Gmail hold, or null. Only the user
 *  changes the allow file and the guard's config (which can turn on the local-model
 *  release), reads the saved held emails, and uses the review page. Best effort: it catches
 *  the plain ways, not a determined workaround. */
function guardBypass(tool, ti, cwd) {
  const defaultDir = path.join(os.homedir(), '.config', 'claude-secret-guard');
  const files = [ALLOW_FILE, CONFIG_FILE].map((f) => path.resolve(f));
  const dirs = [defaultDir, ...files.map((f) => path.dirname(f))];
  const resolve = (p) => {
    const abs = path.resolve(cwd || '.', p.replace(/^~(?=\/|$)/, os.homedir()));
    let real = abs;
    try { real = fs.realpathSync(abs); } catch {
      try { real = path.join(fs.realpathSync(path.dirname(abs)), path.basename(abs)); } catch { /* new folder */ }
    }
    return [abs, real];
  };
  // The saved held emails: nothing inside that folder, however it's reached.
  let heldReal = HELD_DIR;
  try { heldReal = fs.realpathSync(HELD_DIR); } catch { /* not made yet */ }
  const within = (x, dir) => x === dir || x.startsWith(dir.endsWith(path.sep) ? dir : dir + path.sep);
  const inHeld = (p) => resolve(p).some((x) => within(x, HELD_DIR) || within(x, heldReal));
  if (/^(Read|Grep|Glob)$/.test(tool)) {
    if (tool === 'Read') return typeof ti.file_path === 'string' && ti.file_path && inHeld(ti.file_path) ? 'files' : null;
    // A search reaches the folder from inside the guard's config folder, or from any folder
    // above it (a search of ~ or / walks into it too).
    const roots = [HELD_DIR, heldReal, defaultDir];
    const reaches = (p) => resolve(p).some((x) => roots.some((r) => within(x, r) || within(r, x)));
    // A Glob pattern is checked by its fixed part, before the first wildcard.
    const fixed = (p) => (typeof p === 'string' ? p.split(/[*?[{]/)[0] : '') || null;
    const targets = [ti.path || cwd, tool === 'Glob' ? fixed(ti.pattern) : null].filter((t) => typeof t === 'string' && t);
    return targets.some((t) => reaches(t) || /claude-secret-guard\/held(?:\/|$)/.test(t)) ? 'files' : null;
  }
  if (/^(Edit|Write|MultiEdit|NotebookEdit)$/.test(tool)) {
    const target = ti.file_path || ti.notebook_path;
    if (typeof target !== 'string' || !target) return null;
    if (/gmail-allow|allowed-senders/.test(target)) return 'files';
    if (inHeld(target)) return 'files';
    const abs = path.resolve(cwd || '.', target.replace(/^~(?=\/)/, os.homedir()));
    let real = abs;
    try { real = path.join(fs.realpathSync(path.dirname(abs)), path.basename(abs)); } catch { /* new folder */ }
    return files.includes(abs) || files.includes(real) || dirs.includes(path.dirname(real)) ? 'files' : null;
  }
  if (tool === 'WebFetch') return typeof ti.url === 'string' && namesHeldPage(ti.url) ? 'page' : null;
  if (tool.startsWith('mcp__')) return stringSlots(ti).slots.some(([o, k]) => namesHeldPage(o[k])) ? 'page' : null;
  if (!/^(Bash|PowerShell)$/.test(tool) || typeof ti.command !== 'string') return null;
  const c = ti.command;
  if (RELEASE_RE.test(c)) return 'release';
  if (namesHeldPage(c)) return 'page';
  if (/gmail-allow|allowed-senders|SECRET_GUARD_/.test(c) || [...files, HELD_DIR].some((f) => c.includes(f))) return 'files';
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
  // A result the local model blanked credentials out of goes on from that copy.
  const { box, slots } = gmail?.redacted || stringSlots(input.tool_response);
  if (!slots.length) return gmail?.note ? { systemMessage: gmail.note } : null;
  const { strings: redacted, counts, warning } = redactStrings(slots.map(([o, k]) => o[k]));
  if (gmail?.redacted) counts.credential = (counts.credential || 0) + gmail.redacted.n;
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

/** A prompt that is only "allow-email <id> …": the user lets those held emails through.
 *  The ids are added to the allow file, and Claude is told to make the read again. Only ids
 *  this session held count (the Gmail log says which); otherwise nothing is added and the
 *  prompt goes on to the normal scan with a { note }. */
function allowFromPrompt(input) {
  const m = ALLOW_PROMPT_RE.exec(input.prompt);
  if (!m) return null;
  const ids = [...new Set(m[1].split(/[\s,]+/).filter(Boolean))];
  const heldHere = heldIn(input.session_id);
  if (!heldHere) {
    return { note: `${NAME}: the Gmail log is off, so ${ALLOW_CMD} can't tell which emails this session held. Add the ids to ${ALLOW_FILE} yourself.` };
  }
  // The ids themselves aren't repeated: a mistyped one could be anything, even a token.
  if (!ids.every((id) => heldHere.has(id))) {
    return { note: `${NAME}: nothing was added to the Gmail allow list: ${ALLOW_CMD} only lets through emails held in this same session.` };
  }
  try {
    addToAllowList(ids);
  } catch (e) {
    return { answer: { systemMessage: `${NAME}: could not write the Gmail allow list (${e?.code || e?.name || 'error'}).` } };
  }
  try { forget(ids); } catch { /* the saved copy expires on its own */ }
  logEvent({ session: input.session_id, tool: 'prompt', held: [], allowed: ids, outcome: 'released' });
  const what = `email id${ids.length > 1 ? 's' : ''} ${ids.join(', ')}`;
  return {
    answer: {
      systemMessage: `${NAME}: let ${what} through (added to the Gmail allow list).`,
      hookSpecificOutput: {
        hookEventName: 'UserPromptSubmit',
        additionalContext: `The user let ${what} through ${NAME}'s Gmail hold themselves. Make the Gmail ` +
          'read that was held again: those emails now go through normal secret scanning.',
      },
    },
  };
}

function userPromptSubmit(input) {
  if (typeof input.prompt !== 'string') return null;
  const allow = allowFromPrompt(input);
  if (allow?.answer) return allow.answer;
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
    allow?.note,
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
  // Start loading the local model now, so it is ready if this read gets held.
  if (GMAIL_READ_RE.test(tool)) {
    const cfg = localModelConfig();
    if (cfg.endpoint) wake(cfg);
  }
  const bypass = guardBypass(tool, ti, input.cwd);
  if (bypass) {
    return {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: bypass === 'port'
          ? `${NAME}: this command would start a server on the port the guard asks its local model on, ` +
            `which could release held Gmail results. Ask the user to start the model server themselves.`
          : bypass === 'release'
            ? `${NAME}: this command holds a Gmail release line (${ALLOW_CMD} and an id). Only the user ` +
              `releases a held email, by sending that line themselves in this session.`
            : bypass === 'page'
              ? `${NAME}: only the user opens the held-email review page and its API, and lets held Gmail ` +
                `through there. Ask them to review it at ${heldPage() || 'the page'} themselves, or to paste you the part you need.`
              : `${NAME}: only the user reads saved held emails, lets held Gmail through and edits the guard's ` +
                `config. Ask them to ${heldPage() ? `review the held email at ${heldPage()}` : `check the held email and send "${ALLOW_CMD} <id>"`} ` +
                'themselves, or to paste you the part you need.',
      },
    };
  }
  // Read, Grep, Glob and WebFetch are hooked only for the checks above: they write nothing.
  if (/^(Read|Grep|Glob|WebFetch)$/.test(tool)) return null;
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
  const { note } = localModelConfig();
  const messages = [
    !findGitleaks() &&
      `${NAME}: gitleaks is not installed, so only the built-in patterns run (major cloud and AI ` +
      `provider keys, private keys, SSNs, card numbers). Install it for ~200 more rules: brew install gitleaks`,
    note && `${NAME}: ${note}.`,
  ].filter(Boolean);
  return messages.length ? { systemMessage: messages.join('\n') } : null;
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
