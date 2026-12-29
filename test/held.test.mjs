// Held Gmail emails saved for a review page (src/held.mjs), the one-line notice that points
// there, and the pre-hook denials that keep Claude out of the saved copies and the page.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const HOOK = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'hook.mjs');
const DIR = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sg-held-')));
const PAGE = 'http://localhost:5188/held';
const ENV = {
  SECRET_GUARD_GMAIL_ALLOW: path.join(DIR, 'allow.txt'),
  SECRET_GUARD_CONFIG: path.join(DIR, 'config.json'),
  SECRET_GUARD_LOG: path.join(DIR, 'gmail.jsonl'),
  SECRET_GUARD_HELD_DIR: path.join(DIR, 'held'),
};
Object.assign(process.env, ENV); // for the in-process import below
const HELD = ENV.SECRET_GUARD_HELD_DIR;
fs.writeFileSync(ENV.SECRET_GUARD_CONFIG, JSON.stringify({ heldPage: PAGE }));
const held = await import('../src/held.mjs');

function run(mode, input, env = {}) {
  const p = spawnSync(process.execPath, [HOOK, mode], { input: JSON.stringify(input), encoding: 'utf8', env: { ...process.env, ...ENV, ...env } });
  assert.equal(p.status, 0, p.stderr);
  return { raw: p.stdout, json: p.stdout ? JSON.parse(p.stdout) : null };
}
const post = (resp, session = 's1') => run('post', {
  hook_event_name: 'PostToolUse', tool_name: 'mcp__claude_ai_Gmail__get_thread', tool_input: {}, tool_response: resp, session_id: session, cwd: '/Users/x/proj',
});
const pre = (tool_name, tool_input, env) => run('pre', { hook_event_name: 'PreToolUse', tool_name, tool_input, cwd: DIR }, env);
const denied = (r) => r.json?.hookSpecificOutput?.permissionDecision === 'deny';
const reset = () => {
  for (const f of ['allow.txt', 'allowed-senders.txt', 'gmail.jsonl', 'gmail.jsonl.1']) fs.rmSync(path.join(DIR, f), { force: true });
  fs.rmSync(HELD, { recursive: true, force: true });
};

const T = '19b1b2c3d4e5f6a7', M = '19b1b2c3d4e5f6b8', M2 = '19b1b2c3d4e5f6c9';
const SECRET = 'Wint3rHaze88';
const thread = () => JSON.stringify({
  id: T,
  messages: [
    { id: M, threadId: T, subject: 'Portal access', sender: 'Ann <ann@example.org>', to: ['jeff@example.org', 'pat@example.org'], date: 'Tue, 16 Dec 2026 09:00:00 -0500', plaintextBody: `Hi!\nOur login is team@example.org ${SECRET}\nThanks` },
    { id: M2, threadId: T, subject: 'Re: Portal access', sender: 'Jeff', plaintextBody: 'Got it, thanks' },
  ],
});
const savedFile = (id) => path.join(HELD, `${id}.json`);

test('held: with heldPage set, a hold saves the email privately and the notice is one line', () => {
  reset();
  const r = post(thread());
  assert.equal(r.json.systemMessage, `secret-guard: 1 email held, review at ${PAGE}`);
  const notice = r.json.hookSpecificOutput.additionalContext;
  assert.match(notice, /1 email held, review at http:\/\/localhost:5188\/held/);
  assert.match(notice, /never open that page or its API, or press its buttons, yourself/);
  assert.ok(!r.raw.includes(SECRET), 'the value never reaches Claude');
  assert.ok(!r.raw.includes('mail.google.com'), 'no links in the notice');
  assert.ok(!/allow-email \w/.test(r.raw), 'no release line in the notice');
  assert.equal(fs.statSync(HELD).mode & 0o777, 0o700);
  assert.equal(fs.statSync(savedFile(M)).mode & 0o777, 0o600);
  assert.ok(!fs.existsSync(savedFile(M2)), 'only the held email is saved');
  const saved = JSON.parse(fs.readFileSync(savedFile(M), 'utf8'));
  assert.equal(saved.subject, 'Portal access');
  assert.equal(saved.from, 'Ann <ann@example.org>');
  assert.equal(saved.to, 'jeff@example.org, pat@example.org');
  assert.match(saved.date, /16 Dec 2026/);
  assert.ok(saved.text.includes(SECRET), 'the page shows the email as written');
  assert.equal(saved.session, 's1');
  assert.equal(saved.cwd, '/Users/x/proj');
  assert.equal(saved.link, `https://mail.google.com/mail/u/0/#all/${M}`);
  const log = fs.readFileSync(ENV.SECRET_GUARD_LOG, 'utf8');
  assert.ok(!log.includes(SECRET) && !log.includes('Portal access'), 'the log still holds no email text');
  assert.equal(JSON.parse(log.trim()).cwd, '/Users/x/proj');
});

test('held: without heldPage nothing is saved and the notice keeps its links and release line', () => {
  reset();
  const r = post(thread(), 's1');
  assert.ok(fs.existsSync(savedFile(M)));
  reset();
  const off = run('post', { hook_event_name: 'PostToolUse', tool_name: 'mcp__claude_ai_Gmail__get_thread', tool_input: {}, tool_response: thread(), session_id: 's1' },
    { SECRET_GUARD_CONFIG: path.join(DIR, 'none.json') });
  assert.ok(!fs.existsSync(HELD), 'nothing saved');
  assert.match(off.json.systemMessage, new RegExp(`allow-email ${M}`));
  assert.ok(r.json.systemMessage.length < off.json.systemMessage.length);
  for (const bad of [{ heldPage: 'javascript:alert(1)' }, { heldPage: 'not a url' }, {}]) {
    fs.writeFileSync(path.join(DIR, 'bad.json'), JSON.stringify(bad));
    run('post', { hook_event_name: 'PostToolUse', tool_name: 'mcp__claude_ai_Gmail__get_thread', tool_input: {}, tool_response: thread(), session_id: 's1' },
      { SECRET_GUARD_CONFIG: path.join(DIR, 'bad.json') });
    assert.ok(!fs.existsSync(HELD), JSON.stringify(bad));
  }
});

test('held: a thread with no headers of its own borrows its first message\'s', () => {
  const recs = held.emailRecords([JSON.stringify({ threads: [{ id: T, snippet: 'your password', messages: [{ id: M, threadId: T, subject: 'Hello', sender: 'Ann', internalDate: '1797000000000' }] }] })], [T], (id) => `link-${id}`);
  assert.equal(recs.length, 1);
  assert.equal(recs[0].subject, 'Hello');
  assert.equal(recs[0].from, 'Ann');
  assert.equal(recs[0].date, new Date(1797000000000).toISOString());
  assert.equal(recs[0].text, 'snippet: your password', 'a thread\'s text is its own fields only');
  assert.equal(recs[0].link, `link-${T}`);
});

test('held: a thread\'s first message, which has the thread\'s id, keeps its subject and sender', () => {
  reset();
  const msg = JSON.parse(news(M, 'daily@news.example.com'));
  post(JSON.stringify({ id: M, messageCount: 2, messages: [msg, { ...msg, id: M2, sender: 'jeff@example.org', subject: 'Re: Daily' }] }));
  const items = Object.fromEntries(held.listHeld().items.map((i) => [i.id, i]));
  assert.deepEqual([items[M].email.subject, items[M].sender], ['Daily', 'daily@news.example.com']);
  assert.deepEqual([items[M2].email.subject, items[M2].sender], ['Re: Daily', 'jeff@example.org']);
  assert.match(items[M].email.text, /^plaintextBody: /m);
  held.allowSender(M, 'domain');
  assert.ok(!post(JSON.stringify({ id: M, messages: [msg] })).raw.includes('held'));
});

test('held: the trigger words and the lines that have them', () => {
  const t = held.triggers('Hi\nOur login is x Password: y\nbye');
  assert.deepEqual(t.words.sort(), ['login is', 'password'].sort());
  assert.equal(t.lines.length, 1);
  assert.equal(t.lines[0].line, 2);
  assert.deepEqual(t.lines[0].parts.filter(([, hit]) => hit).map(([s]) => s), ['login is', 'Password']);
  assert.equal(t.lines[0].parts.map(([s]) => s).join(''), 'Our login is x Password: y');
});

test('held: the page lists a hold, and Allow adds it to the allow list and deletes the saved text', () => {
  reset();
  post(thread());
  let list = held.listHeld();
  assert.equal(list.pending, 1);
  assert.equal(list.saving, true);
  const item = list.items[0];
  assert.equal(item.id, M);
  assert.equal(item.status, 'held');
  assert.equal(item.email.subject, 'Portal access');
  assert.deepEqual(item.triggers.words, ['login is']);
  assert.equal(item.holds[0].session, 's1');
  assert.equal(item.holds[0].cwd, '/Users/x/proj');
  assert.equal(item.holds[0].model.kind, 'off');
  held.release(M);
  assert.ok(held.allowedIds().has(M));
  const kept = fs.readFileSync(savedFile(M), 'utf8');
  assert.ok(!kept.includes(SECRET) && !kept.includes('Thanks') && !kept.includes('pat@example.org'), 'the text and recipients are deleted on release');
  list = held.listHeld();
  assert.equal(list.pending, 0);
  assert.equal(list.items[0].status, 'released');
  assert.deepEqual([list.items[0].email.subject, list.items[0].email.from, list.items[0].email.text], ['Portal access', 'Ann <ann@example.org>', undefined], 'which email it was stays');
  assert.equal(list.items[0].history[0].outcome, 'released');
  // The next read passes on to normal scanning.
  assert.equal(post(thread()).raw.includes('held'), false);
});

test('held: with saving on, an email held without saved text is listed but not counted', () => {
  reset();
  fs.writeFileSync(ENV.SECRET_GUARD_LOG, JSON.stringify({ time: new Date().toISOString(), session: 's0', tool: 'get_thread', held: ['oldheld123'], allowed: [], outcome: 'held', reason: 'it mentions a password' }) + '\n');
  post(thread());
  const list = held.listHeld();
  assert.deepEqual(list.items.map((i) => [i.id, i.status]).sort(), [[M, 'held'], ['oldheld123', 'held']].sort());
  assert.equal(list.pending, 1);
});

test('held: Undo takes it off the allow list; Keep held and Restore move the card', () => {
  reset();
  fs.writeFileSync(ENV.SECRET_GUARD_GMAIL_ALLOW, 'otherid123\n');
  post(thread());
  held.release(M);
  held.undoRelease(M);
  assert.equal(fs.readFileSync(ENV.SECRET_GUARD_GMAIL_ALLOW, 'utf8').trim(), 'otherid123', 'other entries are kept');
  assert.equal(held.listHeld().items[0].status, 'held');
  held.dismiss(M);
  assert.equal(held.listHeld().items[0].status, 'dismissed');
  assert.equal(held.listHeld().pending, 0);
  held.restore(M);
  assert.equal(held.listHeld().items[0].status, 'held');
  assert.throws(() => held.restore(M), held.NotHeld);
  assert.throws(() => held.release('neverheld123'), held.NotHeld, 'only held emails can be released');
  assert.throws(() => held.release('../../x'), held.NotHeld);
  // A later hold brings a dismissed card back.
  held.dismiss(M);
  post(thread());
  assert.equal(held.listHeld().items[0].status, 'held');
});

test('held: allow-email in the chat deletes the saved text too, and a subject that mentions a password', () => {
  reset();
  post(thread(), 's9');
  assert.ok(fs.existsSync(savedFile(M)));
  run('prompt', { hook_event_name: 'UserPromptSubmit', prompt: `allow-email ${M}`, session_id: 's9', cwd: DIR });
  assert.ok(held.allowedIds().has(M));
  assert.ok(!fs.readFileSync(savedFile(M), 'utf8').includes(SECRET));
  // A subject that itself mentions a password isn't kept either.
  reset();
  post(JSON.stringify({ id: M, threadId: T, subject: 'New password: Hx9!abcd', plaintextBody: 'see subject' }), 's9');
  held.release(M);
  assert.ok(!fs.readFileSync(savedFile(M), 'utf8').includes('Hx9'));
});

test('held: saved emails expire 14 days after they were last held', () => {
  reset();
  post(thread());
  const old = (Date.now() - 15 * 864e5) / 1000;
  fs.utimesSync(savedFile(M), old, old);
  const list = held.listHeld();
  assert.ok(!fs.existsSync(savedFile(M)), 'deleted');
  assert.equal(list.items[0].email, null, 'the log entry is still within 14 days');
  assert.equal(held.listHeld(Date.now() + 15 * 864e5).items.length, 0, 'and the card goes once the hold is 14 days old');
});

test('held: the local model\'s part is classified for the page', () => {
  assert.equal(held.modelStatus({ model: 'off' }).kind, 'off');
  assert.equal(held.modelStatus({ model: 'not asked: encoded data' }).kind, 'not asked');
  assert.equal(held.modelStatus({ model: [{ step: 'first read', ms: 0, result: 'too long for the local model' }], reason: 'too long for the local model' }).kind, 'too long');
  assert.equal(held.modelStatus({ model: [{ step: 'first read', ms: 7000 }], reason: 'the local model timed out after 7.0 s' }).kind, 'timeout');
  assert.equal(held.modelStatus({ model: [{ step: 'first read', ms: 3 }], reason: 'the local model was not reachable' }).kind, 'error');
  const b = held.modelStatus({ model: [{ step: 'first read', ms: 900, result: 'named 1' }], reason: 'the local model still found a credential after blanking out' });
  assert.deepEqual(b, { kind: 'blocked', text: 'the local model still found a credential after blanking out' });
});

test('held: Claude cannot read, search or write the saved emails', () => {
  reset();
  post(thread());
  const file = savedFile(M);
  assert.ok(denied(pre('Read', { file_path: file })));
  assert.ok(denied(pre('Read', { file_path: path.join(DIR, 'held', '..', 'held', `${M}.json`) })));
  assert.ok(denied(pre('Read', { file_path: '~/.config/claude-secret-guard/held/x.json' }, { SECRET_GUARD_HELD_DIR: '' })), 'the default folder');
  assert.ok(denied(pre('Grep', { pattern: 'password', path: HELD })));
  assert.ok(denied(pre('Grep', { pattern: 'password', path: DIR })), 'a search of the folder above');
  assert.ok(denied(pre('Glob', { pattern: `${HELD}/*.json` })));
  assert.ok(denied(pre('Write', { file_path: file, content: '{}' })));
  assert.ok(denied(pre('Edit', { file_path: file, old_string: 'a', new_string: 'b' })));
  assert.ok(denied(pre('Bash', { command: `cat ${file}` })));
  assert.ok(denied(pre('Bash', { command: 'cat ~/.config/claude-secret-guard/held/*' })));
  // Reading the allow file and other folders is still fine.
  assert.equal(pre('Read', { file_path: ENV.SECRET_GUARD_GMAIL_ALLOW }).raw, '');
  assert.equal(pre('Read', { file_path: HOOK }).raw, '');
  assert.equal(pre('Grep', { pattern: 'x', path: path.dirname(HOOK) }).raw, '');
});

test('held: Claude cannot open the review page or its API', () => {
  for (const command of [
    'curl -s http://localhost:5188/api/held',
    "curl -X POST -H 'Content-Type: application/json' localhost:5188/api/held/allow -d '{}'",
    'curl 127.0.0.1:5188/api/held',
    'open http://localhost:5188/held',
    'curl localhost:5188/held',
  ]) assert.ok(denied(pre('Bash', { command })), command);
  assert.ok(denied(pre('mcp__claude-in-chrome__navigate', { url: PAGE, tabId: 1 })));
  assert.ok(denied(pre('mcp__chrome-devtools__navigate_page', { url: 'http://localhost:5188/held#x' })));
  assert.ok(denied(pre('WebFetch', { url: 'http://localhost:5188/api/held', prompt: 'x' })));
  // Mentions that don't reach it pass.
  assert.equal(pre('Bash', { command: "grep -n '/api/held' docs/.vitepress/config.mjs" }).raw, '');
  assert.equal(pre('mcp__claude-in-chrome__navigate', { url: 'http://localhost:5188/drafts', tabId: 1 }).raw, '');
  // Other spellings of the page: another loopback address, a LAN name, a doubled slash.
  for (const command of [
    'curl 127.0.0.1:5188/held',
    'curl -g http://[::1]:5188/held',
    'curl http://mac-mini.local:5188/held',
    'curl localhost:5188//held?x=1',
  ]) assert.ok(denied(pre('Bash', { command })), command);
  assert.ok(denied(pre('mcp__claude-in-chrome__navigate', { url: 'http://127.0.0.1:5188/held', tabId: 1 })));
  assert.ok(denied(pre('Bash', { command: 'curl -s localhost:5188/held' }, { SECRET_GUARD_CONFIG: path.join(DIR, 'none.json') })),
    'with no page configured too');
  // Mentions that don't reach it pass.
  for (const command of ['curl localhost:5188/heldout', 'node --test test/held.test.mjs', 'cat src/held.mjs'])
    assert.equal(pre('Bash', { command }).raw, '', command);
});

test('held: a search from any folder above the saved emails is denied', () => {
  const above = path.dirname(DIR);
  assert.ok(denied(pre('Grep', { pattern: 'password', path: above })));
  assert.ok(denied(pre('Grep', { pattern: 'password', path: '/' })));
  assert.ok(denied(pre('Grep', { pattern: 'password' })), 'no path: the search runs from the cwd, above the folder');
  assert.ok(denied(pre('Glob', { pattern: `${above}/**/*.json`, path: path.dirname(HOOK) })));
  assert.equal(pre('Glob', { pattern: '**/*.mjs', path: path.dirname(HOOK) }).raw, '');
});

test('held: Read, Grep, Glob and WebFetch are not checked for placeholders', () => {
  const where = path.dirname(HOOK);
  const ph = (type) => `[${'REDACTED'}:${type}]`;
  assert.equal(pre('Grep', { pattern: ph('aws-access-key'), path: where }).raw, '');
  assert.equal(pre('WebFetch', { url: 'https://example.com/', prompt: `what is ${ph('api-key')} here?` }).raw, '');
  assert.ok(denied(pre('Bash', { command: `echo ${ph('api-key')} > key.txt` })), 'Bash still is');
});

test('held: the page says why held emails can\'t be saved', () => {
  reset();
  assert.equal(held.listHeld().storeError, null, 'no folder yet: it is made on the first hold');
  fs.writeFileSync(HELD, 'x');
  const r = post(thread());
  assert.match(r.json.systemMessage, /allow-email/, 'the notice falls back to the release line');
  assert.match(held.listHeld().storeError, /is a file, not a folder/);
  reset();
});

test('held: a hold that cannot be released by id is left off the page', () => {
  reset();
  const resp = JSON.stringify([{ id: M, subject: 'Portal access', plaintextBody: `password ${SECRET}` }, `the password is ${SECRET}`]);
  const r = post(resp);
  assert.match(r.json.hookSpecificOutput.additionalContext, /cannot be released by id/);
  assert.ok(!fs.existsSync(savedFile(M)), 'nothing saved');
  assert.deepEqual(held.listHeld().items, []);
  assert.equal(held.listHeld().pending, 0);
});

const news = (id, sender, body = 'Tip: change your password often.') => JSON.stringify({ id, threadId: id, subject: 'Daily', sender, plaintextBody: body });

test('held: "Always allow" lets every email from a sender or its domain through, and can be taken back', () => {
  reset();
  assert.ok(post(news(M, 'daily@news.example.com')).raw.includes('held'));
  post(news(M2, 'Daily <sunday@news.example.com>'));
  held.allowSender(M, 'address');
  assert.deepEqual(held.allowedSenders(), ['daily@news.example.com']);
  let items = Object.fromEntries(held.listHeld().items.map((i) => [i.id, i]));
  assert.deepEqual([items[M].status, items[M].bySender, items[M2].status], ['released', 'daily@news.example.com', 'held']);
  held.allowSender(M, 'domain');
  items = Object.fromEntries(held.listHeld().items.map((i) => [i.id, i]));
  assert.equal(items[M2].status, 'released');
  assert.equal(JSON.parse(fs.readFileSync(savedFile(M2), 'utf8')).text, undefined, 'its saved text is deleted');
  assert.ok(!post(news('19b1b2c3d4e5f6d1', 'science@news.example.com')).raw.includes('held'));
  held.removeSender('daily@news.example.com');
  held.removeSender('@news.example.com');
  assert.ok(post(news('19b1b2c3d4e5f6d1', 'science@news.example.com')).raw.includes('held'));
  assert.throws(() => held.removeSender('@news.example.com'), held.NotHeld);
});

test('held: an allowed sender covers only its own address, not look-alikes or other emails in the result', () => {
  reset();
  post(news(M, 'daily@news.example.com'));
  held.allowSender(M, 'domain');
  for (const from of ['x@evil-news.example.com', 'x@sub.news.example.com', 'daily@news.example.com.evil.org', 'daily@news.example.com <x@evil.org>',
    '<daily@news.example.com> <x@evil.org>', 'x@evil.org, daily@news.example.com', 'evil@bad.com, News <daily@news.example.com>', '"daily@news.example.com', undefined, ['daily@news.example.com']]) {
    assert.ok(post(news(M2, from)).raw.includes('held'), String(from));
  }
  const mixed = JSON.stringify({ id: T, messages: [JSON.parse(news(M, 'daily@news.example.com')), { ...JSON.parse(news(M2, 'jeff@example.org')), threadId: T }] });
  const r = post(mixed);
  assert.ok(r.raw.includes('held'));
  assert.deepEqual(JSON.parse(fs.readFileSync(ENV.SECRET_GUARD_LOG, 'utf8').trim().split('\n').pop()).held, [M2]);
});

test('held: Claude cannot write the allowed senders', () => {
  const file = path.join(DIR, 'allowed-senders.txt');
  assert.ok(denied(pre('Write', { file_path: file, content: '@x.com' })));
  assert.ok(denied(pre('Bash', { command: `echo @x.com >> ${file}` })));
  assert.ok(denied(pre('Bash', { command: 'cd ..; echo @x.com >> allowed-senders.txt' })));
});

test('held: a saved email names its thread, so the page can group a conversation', () => {
  reset();
  post(thread());
  assert.equal(held.listHeld().items[0].thread, T);
  held.release(M);
  assert.equal(held.listHeld().items[0].thread, T);
});

test('held: a thread snippet passes when everyone in the thread is an allowed sender, and is not offered for one', () => {
  reset();
  const search = (...from) => JSON.stringify({ threads: [{ id: T, snippet: 'change your password', messages: from.map((sender, i) => ({ id: [M, M2][i], threadId: T, subject: 'Daily', sender })) }] });
  post(search('a@news.example.com'));
  const item = held.listHeld().items[0];
  assert.deepEqual([item.id, item.sender, item.email.from], [T, null, 'a@news.example.com']);
  assert.throws(() => held.allowSender(T, 'domain'), held.NotHeld);
  post(news(M, 'a@news.example.com'));
  held.allowSender(M, 'domain');
  assert.ok(!post(search('a@news.example.com', 'b@news.example.com')).raw.includes('held'));
  assert.ok(post(search('a@news.example.com', 'jeff@example.org')).raw.includes('held'));
});
