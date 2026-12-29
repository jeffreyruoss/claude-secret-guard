// Held Gmail emails: the allow list, and (when the config names a review page) a private
// copy of each held email's text for that page.
//
// The hook (hook.mjs) holds a Gmail read that mentions a password. With `heldPage` set in the
// config, it also saves each held email here, so the user can read it on that page (the
// Command Center's /held) and let it through with a button, instead of following links in a
// chat notice that is easy to miss. Without `heldPage`, nothing is saved.
//
//   ~/.config/claude-secret-guard/held/<email id>.json   (SECRET_GUARD_HELD_DIR sets another
//   folder; 0700, files 0600). A file is deleted when its email is let through, and 14 days
//   after the email was last held. The pre hook denies Claude reading or writing this folder.
//
// The page's own state (released, undone, dismissed) is kept in the Gmail log (log.mjs), which
// holds ids and reasons only, never email text.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { CONFIG_FILE } from './local-model.mjs';
import { LOG_FILE, logEvent } from './log.mjs';

// What makes a Gmail read "mention a password" (see hook.mjs for why these words).
export const PASSWORD_RE = /pass(?:word|wd)|\bpwd\b|\bpw\s*[:=]|\bpass\s*[:=]|\blog-?in\s*(?:is\b|[:=])/i;
const PASSWORD_RE_G = new RegExp(PASSWORD_RE.source, 'gi');
export const ID_RE = /^[0-9A-Za-z_-]{6,64}$/;
// The connector's own link to an email (its viewUrl), used in the hold notice and the page.
export const GMAIL_URL_RE = /^https:\/\/mail\.google\.com\/[^\s<>"'`]{1,300}$/;
// Fields the Gmail connector fills in itself (never text from the sender).
export const GMAIL_META_KEYS = new Set(['id', 'threadId', 'messageId', 'historyId', 'internalDate', 'labelIds', 'viewUrl', 'sizeEstimate', 'attachmentIds', 'nextPageToken', 'resultSizeEstimate']);
export const ALLOW_FILE = process.env.SECRET_GUARD_GMAIL_ALLOW
  || path.join(os.homedir(), '.config', 'claude-secret-guard', 'gmail-allow.txt');
export const HELD_DIR = path.resolve(process.env.SECRET_GUARD_HELD_DIR
  || path.join(os.homedir(), '.config', 'claude-secret-guard', 'held'));
export const KEEP_DAYS = 14;
const MAX_TEXT = 100_000; // characters of one email's text kept; the rest is cut
const MAX_FILE_BYTES = 2 * 1024 * 1024;

/** A regular file's text, or null (missing, not a file, too big). Never opens FIFOs or
 *  devices, which would block. */
export function readSmallFile(file) {
  try {
    const st = fs.statSync(file);
    if (!st.isFile()) return null;
    if (st.size > MAX_FILE_BYTES) return { tooBig: true };
    return { text: fs.readFileSync(file, 'utf8') };
  } catch { return null; }
}

/** The review page's URL from the config (`"heldPage": "http://localhost:5188/held"`), or
 *  null: then held emails aren't saved and the notice carries links and the release line. */
export function heldPage() {
  const read = readSmallFile(CONFIG_FILE);
  if (!read?.text) return null;
  let url;
  try { url = new URL(JSON.parse(read.text)?.heldPage); } catch { return null; }
  return /^https?:$/.test(url.protocol) && !url.username && !url.password && url.href.length <= 200 ? url.href : null;
}

// --- The allow list ---------------------------------------------------------------------

export function allowedIds() {
  return new Set((readSmallFile(ALLOW_FILE)?.text || '').split(/\s+/).filter(Boolean));
}

/** Adds ids to the allow file (one per line). Throws when it can't be written. */
export function addToAllowList(ids) {
  const have = allowedIds();
  const add = [...new Set(ids)].filter((id) => !have.has(id));
  if (!add.length) return;
  fs.mkdirSync(path.dirname(ALLOW_FILE), { recursive: true });
  const text = readSmallFile(ALLOW_FILE)?.text || '';
  fs.appendFileSync(ALLOW_FILE, (text && !text.endsWith('\n') ? '\n' : '') + add.join('\n') + '\n', { mode: 0o600 });
}

/** Takes an id off the allow file, keeping every other line. */
function removeFromAllowList(id) {
  const text = readSmallFile(ALLOW_FILE)?.text;
  if (!text) return;
  const kept = text.split('\n').filter((line) => line.trim() !== id);
  writeAtomic(ALLOW_FILE, kept.join('\n'));
}

function writeAtomic(file, text) {
  const tmp = `${file}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, text, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

/** Senders whose emails are never held (a newsletter), one per line: an address, or @domain for
 *  everyone there (not its subdomains). Next to the allow file, and protected like it. */
const SENDERS_FILE = path.join(path.dirname(ALLOW_FILE), 'allowed-senders.txt');
const ADDRESS_RE = /^[^\s@<>"',;:]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,8}$/;

/** The one address in a sender field ("a@b.com" or "Name <a@b.com>"), or null when it isn't
 *  clearly one (a display name can hold another address). */
export function senderAddress(from) {
  if (typeof from !== 'string' || from.length > 500) return null;
  const s = from.trim().toLowerCase();
  if (ADDRESS_RE.test(s)) return s;
  const m = /^[^<>@,;]*<([^<>\s]+)>$/.exec(s);
  return m && ADDRESS_RE.test(m[1]) ? m[1] : null;
}

export function allowedSenders() {
  return (readSmallFile(SENDERS_FILE)?.text || '').split('\n').map((l) => l.trim().toLowerCase()).filter(Boolean);
}

/** The allowed-senders entry that covers a sender field, or null. */
export function senderEntry(from, senders = allowedSenders()) {
  const address = senderAddress(from);
  return (address && senders.find((e) => e === address || (e.startsWith('@') && address.endsWith(e)))) || null;
}

// --- Saved emails -----------------------------------------------------------------------

const storeFile = (id) => path.join(HELD_DIR, `${id}.json`);

/** Each wanted email's own fields in a Gmail result, for the review page: the header lines it
 *  can show (subject, sender, recipients, date), its text as the guard reads it ("field: value"
 *  lines), and its link. Ownership works as in hook.mjs (mentionOwners): an object with an id
 *  owns its own fields, not those of a message nested in it. A thread with no headers of its
 *  own borrows its first message's. */
export function emailRecords(texts, ids, linkOf, threadOf = (id) => id) {
  const fieldsOf = new Map(); // id → [[field, value]]
  const firstChild = new Map();
  const add = (id, k, v) => { if (!fieldsOf.has(id)) fieldsOf.set(id, []); fieldsOf.get(id).push([k, v]); };
  for (const text of texts) {
    let root;
    try { root = JSON.parse(text); } catch { continue; }
    if (!root || typeof root !== 'object') continue;
    // [node, owner id, the field name under the owner]
    const stack = [[root, null, '']];
    while (stack.length) {
      const [node, owner, field] = stack.pop();
      if (typeof node === 'string' || typeof node === 'number') { if (owner) add(owner, field, String(node)); }
      else if (Array.isArray(node)) { for (let i = node.length - 1; i >= 0; i--) stack.push([node[i], owner, field]); }
      else if (node && typeof node === 'object') {
        const own = node.messageId ?? node.id;
        const named = typeof own === 'string' && ID_RE.test(own);
        const id = named ? own : owner;
        const starts = id !== owner;
        if (starts && owner && !firstChild.has(owner)) firstChild.set(owner, id);
        if (starts && !fieldsOf.has(id)) fieldsOf.set(id, []);
        // A thread's first message has the thread's own id: its fields still count as its own.
        const entries = Object.entries(node);
        for (let i = entries.length - 1; i >= 0; i--) stack.push([entries[i][1], id, named || !field ? entries[i][0] : field]);
      }
    }
  }
  const pick = (fields, re, sep) => {
    const v = [...new Set(fields.filter(([k]) => re.test(k)).map(([, x]) => x.trim()).filter(Boolean))];
    return v.length ? v.join(sep).slice(0, 2000) : '';
  };
  const headersOf = (id) => {
    const f = fieldsOf.get(id) || [];
    const ms = Number(pick(f, /^internalDate$/, ''));
    return {
      subject: pick(f, /^subject$/i, ' '),
      from: pick(f, /^(from|sender)$/i, ', '),
      to: pick(f, /^(to|toRecipients|recipients)$/i, ', '),
      cc: pick(f, /^(cc|ccRecipients)$/i, ', '),
      date: pick(f, /^date$/i, ' ') || (ms > 0 ? new Date(ms).toISOString() : ''),
    };
  };
  return ids.filter((id) => fieldsOf.has(id)).map((id) => {
    const own = headersOf(id);
    const child = firstChild.has(id) ? headersOf(firstChild.get(id)) : {};
    const headers = {};
    for (const k of Object.keys(own)) headers[k] = own[k] || child[k] || '';
    const text = fieldsOf.get(id).filter(([k]) => !GMAIL_META_KEYS.has(k)).map(([k, v]) => (k ? `${k}: ${v}` : v)).join('\n');
    // Its sender is only its first message's, so it can't be allowed by sender.
    const borrowed = !own.from && !!headers.from;
    return { id, thread: threadOf(id), link: linkOf(id), ...headers, ...(borrowed && { borrowed }), text: text.slice(0, MAX_TEXT), truncated: text.length > MAX_TEXT };
  });
}

/** Saves the held emails for the review page. Returns false when they couldn't all be saved
 *  (then the notice falls back to links and the release line). */
export function saveHeld(records, { session, cwd } = {}) {
  try {
    fs.mkdirSync(HELD_DIR, { recursive: true, mode: 0o700 });
    fs.chmodSync(HELD_DIR, 0o700);
    prune();
    for (const r of records) {
      if (!ID_RE.test(r.id)) return false;
      writeAtomic(storeFile(r.id), JSON.stringify({ v: 1, saved: new Date().toISOString(), session, cwd, ...r }));
    }
    return true;
  } catch { return false; }
}

/** Deletes a saved email's text when it is let through. The sender, date and subject stay
 *  (the subject only if it doesn't itself mention a password), so the page's history still
 *  says which email it was, until the usual expiry. */
export function forget(ids) {
  for (const id of ids) {
    if (!ID_RE.test(id)) continue;
    const file = storeFile(id);
    if (!fs.existsSync(file)) continue;
    try {
      const r = readStored(id);
      if (!r) { fs.rmSync(file, { force: true }); continue; }
      const { mtime } = fs.statSync(file);
      const subject = r.subject && !PASSWORD_RE.test(r.subject) ? r.subject : '';
      const kept = { v: 1, saved: r.saved, session: r.session, cwd: r.cwd, id: r.id, thread: r.thread, link: r.link, from: r.from, borrowed: r.borrowed, date: r.date, subject };
      try { writeAtomic(file, JSON.stringify(kept)); fs.utimesSync(file, mtime, mtime); } catch { fs.rmSync(file, { force: true }); }
    } catch { /* can't touch it: the 14-day expiry still deletes it */ }
  }
}

/** Deletes saved emails last held more than KEEP_DAYS ago. */
export function prune(now = Date.now()) {
  let names;
  try { names = fs.readdirSync(HELD_DIR); } catch { return; }
  for (const name of names) {
    const file = path.join(HELD_DIR, name);
    try { if (now - fs.statSync(file).mtimeMs > KEEP_DAYS * 864e5) fs.rmSync(file, { force: true }); } catch { /* gone */ }
  }
}

function readStored(id) {
  const read = readSmallFile(storeFile(id));
  try { return read?.text ? JSON.parse(read.text) : null; } catch { return null; }
}

/** Why the email was held: the trigger words, and each line that has one, split into
 *  [text, isTrigger] parts for highlighting. */
export function triggers(text) {
  const words = new Set();
  const lines = [];
  text.split('\n').forEach((line, i) => {
    if (!PASSWORD_RE.test(line)) return;
    const parts = [];
    let at = 0;
    for (const m of line.matchAll(PASSWORD_RE_G)) {
      if (m.index > at) parts.push([line.slice(at, m.index), false]);
      parts.push([m[0], true]);
      words.add(m[0].toLowerCase().replace(/\s+/g, ' '));
      at = m.index + m[0].length;
    }
    if (at < line.length) parts.push([line.slice(at), false]);
    lines.push({ line: i + 1, parts });
  });
  return { words: [...words], lines };
}

// --- The review page --------------------------------------------------------------------

function readLog() {
  if (LOG_FILE === 'off') return [];
  const events = [];
  for (const file of [LOG_FILE + '.1', LOG_FILE]) {
    const text = readSmallFile(file)?.text;
    if (!text) continue;
    for (const line of text.split('\n')) {
      try { const e = JSON.parse(line); if (e && typeof e.time === 'string') events.push(e); } catch { /* skip */ }
    }
  }
  return events;
}

/** The ids an event is about. */
function idsOf(e) {
  if (Array.isArray(e.ids)) return e.ids;
  if (e.outcome === 'released' || e.outcome === 'allowed') return Array.isArray(e.allowed) ? e.allowed : [];
  return Array.isArray(e.held) ? e.held : [];
}

/** What the local model did with a hold: { kind, text }. kind is off, not asked, too long,
 *  timeout, error, blocked (it read the email and kept the hold), or unknown. */
export function modelStatus(e) {
  const m = e.model;
  if (typeof m === 'string') return { kind: m.startsWith('off') ? 'off' : 'not asked', text: m };
  if (!Array.isArray(m) || !m.length) return { kind: 'unknown', text: 'not recorded' };
  const r = String(e.reason || '');
  const kind = /timed out/.test(r) ? 'timeout'
    : /too long/.test(r) ? 'too long'
      : /not reachable|clear answer/.test(r) ? 'error' : 'blocked';
  return { kind, text: r };
}

const HISTORY = new Set(['released', 'unreleased', 'dismissed', 'restored', 'passed', 'blanked', 'allowed']);

/** Every email held in the last KEEP_DAYS days, newest first, with its saved text (if any),
 *  why it was held, what the local model did, its log, and its status: held (waiting for the
 *  user), dismissed (the user chose to keep it held), released (on the allow list) or passed
 *  (a later read let it through, with any credential blanked out). */
export function listHeld(now = Date.now()) {
  prune(now);
  const since = now - KEEP_DAYS * 864e5;
  const events = readLog().filter((e) => Date.parse(e.time) >= since).sort((a, b) => a.time.localeCompare(b.time));
  const byId = new Map();
  const at = (id) => { if (!byId.has(id)) byId.set(id, []); return byId.get(id); };
  for (const e of events) {
    // A hold with text no email id owns can't be let through by id: the page can't help there.
    if (e.outcome === 'held' && e.releasable === false) continue;
    for (const id of idsOf(e)) if (typeof id === 'string' && ID_RE.test(id)) at(id).push(e);
  }
  // A saved email always counts as held, even with the log off or moved aside.
  let names = [];
  try { names = fs.readdirSync(HELD_DIR); } catch { /* none saved */ }
  const stored = new Map();
  for (const name of names) {
    const id = name.replace(/\.json$/, '');
    if (!ID_RE.test(id) || !name.endsWith('.json')) continue;
    const r = readStored(id);
    if (!r) continue;
    stored.set(id, r);
    const list = at(id);
    if (!list.some((e) => e.outcome === 'held')) list.unshift({ time: r.saved, outcome: 'held', session: r.session, cwd: r.cwd });
  }
  const allow = allowedIds();
  const senders = allowedSenders();
  const items = [];
  for (const [id, list] of byId) {
    const holds = list.filter((e) => e.outcome === 'held');
    if (!holds.length) continue;
    let status = 'held';
    for (const e of list) {
      if (e.outcome === 'held' || e.outcome === 'unreleased' || e.outcome === 'restored') status = 'held';
      else if (e.outcome === 'dismissed') status = 'dismissed';
      else if (e.outcome === 'released' || e.outcome === 'allowed') status = 'released';
      else if (e.outcome === 'passed' || e.outcome === 'blanked') status = 'passed';
    }
    if (allow.has(id)) status = 'released';
    else if (status === 'released') status = 'held'; // taken off the allow file by hand
    const s = stored.get(id);
    const own = s && !s.borrowed;
    const bySender = own ? senderEntry(s.from, senders) : null;
    if (bySender) status = 'released';
    const last = holds[holds.length - 1];
    items.push({
      id,
      status,
      thread: typeof s?.thread === 'string' && ID_RE.test(s.thread) ? s.thread : null,
      sender: own ? senderAddress(s.from) : null,
      bySender,
      link: typeof s?.link === 'string' && GMAIL_URL_RE.test(s.link) ? s.link : `https://mail.google.com/mail/u/0/#all/${id}`,
      email: s ? { subject: s.subject, from: s.from, to: s.to, cc: s.cc, date: s.date, text: s.text, truncated: s.truncated } : null,
      triggers: s?.text ? triggers(s.text) : null,
      lastHeld: last.time,
      holds: holds.reverse().map((e) => ({
        time: e.time, session: e.session || s?.session || '', cwd: e.cwd || (e.session === s?.session ? s?.cwd : '') || '',
        tool: e.tool || '', reason: e.reason || '', model: modelStatus(e), reads: Array.isArray(e.model) ? e.model : [], chars: e.chars ?? null,
        others: (e.held || []).filter((x) => x !== id).length,
      })),
      history: list.filter((e) => HISTORY.has(e.outcome)).reverse().map((e) => ({ time: e.time, outcome: e.outcome, tool: e.tool || '', session: e.session || '' })),
    });
  }
  const rank = { held: 0, dismissed: 1, released: 2, passed: 3 };
  items.sort((a, b) => rank[a.status] - rank[b.status] || b.lastHeld.localeCompare(a.lastHeld));
  // What waits for the user: held emails the page can show. Once saving is on, a held email
  // with no saved text was held before that (or its text expired): it's listed, but not counted.
  const saving = !!heldPage();
  const pending = items.filter((i) => i.status === 'held' && (!saving || i.email?.text)).length;
  return { items, pending, senders, saving, storeError: saving ? storeError() : null, keepDays: KEEP_DAYS, log: LOG_FILE !== 'off' };
}

/** Why held emails can't be saved, or null. saveHeld fails quietly (the notice falls back to
 *  links), so the page says why. */
function storeError() {
  try {
    if (!fs.statSync(HELD_DIR).isDirectory()) return `${HELD_DIR} is a file, not a folder (delete it and the guard makes the folder)`;
    fs.accessSync(HELD_DIR, fs.constants.W_OK);
  } catch (e) {
    if (e.code === 'ENOENT') return null; // made on the first hold
    return `${HELD_DIR} can't be written (${e.code})`;
  }
  return null;
}

export class NotHeld extends Error {}

function heldItem(id, statuses) {
  if (typeof id !== 'string' || !ID_RE.test(id)) throw new NotHeld('bad email id');
  const item = listHeld().items.find((i) => i.id === id);
  if (!item || !statuses.includes(item.status)) throw new NotHeld('that email is not held');
  return item;
}

function logPage(outcome, id) {
  if (LOG_FILE === 'off') throw new NotHeld('the Gmail log is off, so the page cannot keep this');
  logEvent({ tool: 'held-page', ids: [id], outcome });
}

/** The page's Allow button: puts a held email on the allow list and deletes its saved text. */
export function release(id) {
  heldItem(id, ['held', 'dismissed']);
  addToAllowList([id]);
  forget([id]);
  logEvent({ tool: 'held-page', held: [], allowed: [id], outcome: 'released' });
}

/** The page's "Always allow" button: the sender of a held (or let through) email is never held
 *  again, by address or by whole domain. */
export function allowSender(id, scope) {
  const { sender } = heldItem(id, ['held', 'dismissed', 'released', 'passed']);
  if (!sender) throw new NotHeld("that email's sender isn't known");
  const entry = scope === 'domain' ? sender.slice(sender.lastIndexOf('@')) : sender;
  const have = allowedSenders();
  if (!have.includes(entry)) {
    fs.mkdirSync(path.dirname(SENDERS_FILE), { recursive: true });
    writeAtomic(SENDERS_FILE, [...have, entry].join('\n') + '\n');
  }
  forget(listHeld().items.filter((i) => i.bySender === entry).map((i) => i.id));
}

/** Takes an entry off the allowed senders. */
export function removeSender(entry) {
  const have = allowedSenders();
  if (!have.includes(entry)) throw new NotHeld('that sender is not on the list');
  writeAtomic(SENDERS_FILE, have.filter((e) => e !== entry).map((e) => e + '\n').join(''));
}

/** Undo: takes a released email off the allow list, so the next read holds it again. */
export function undoRelease(id) {
  heldItem(id, ['released']);
  removeFromAllowList(id);
  logPage('unreleased', id);
}

/** Keep held: moves the card to the dismissed list (the email stays held). */
export function dismiss(id) {
  heldItem(id, ['held']);
  logPage('dismissed', id);
}

export function restore(id) {
  heldItem(id, ['dismissed']);
  logPage('restored', id);
}
