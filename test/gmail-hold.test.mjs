// Gmail reads that mention a password are held whole (see gmailCheck in src/hook.mjs).
// The local-model check is kept off here (no config file), whatever this machine has set up.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const HOOK = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'hook.mjs');
const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-gmail-'));
const ALLOW = path.join(DIR, 'allow.txt');
const LOG = path.join(DIR, 'gmail.jsonl');

function run(mode, input, env = {}) {
  const p = spawnSync(process.execPath, [HOOK, mode], {
    input: JSON.stringify(input), encoding: 'utf8',
    env: { ...process.env, SECRET_GUARD_GMAIL_ALLOW: ALLOW, SECRET_GUARD_CONFIG: path.join(DIR, 'no-config.json'), SECRET_GUARD_LOG: LOG, SECRET_GUARD_HELD_DIR: path.join(DIR, 'held'), ...env },
  });
  assert.equal(p.status, 0, p.stderr);
  return { raw: p.stdout, json: p.stdout ? JSON.parse(p.stdout) : null };
}
const post = (tool_name, tool_response) =>
  run('post', { hook_event_name: 'PostToolUse', tool_name, tool_input: {}, tool_response });
const pre = (tool_name, tool_input) =>
  run('pre', { hook_event_name: 'PreToolUse', tool_name, tool_input, cwd: DIR });

function withAllow(ids, fn) {
  fs.writeFileSync(ALLOW, ids.join('\n') + '\n');
  try { return fn(); } finally { fs.rmSync(ALLOW); }
}
const heldText = (r) => {
  const out = r.json.hookSpecificOutput.updatedToolOutput;
  return typeof out === 'string' ? out : JSON.stringify(out);
};

const PROSE = 'All done! I could not add you as an owner, our login is team@example.org Wint3rHaze88 Text me';
const thread = (id, body) => JSON.stringify({ threads: [{ id, snippet: body }] });
const T = '19a1b2c3d4e5f6a7', M = '19a1b2c3d4e5f6b8', M2 = '19a1b2c3d4e5f6c9';
const getThread = (...messages) => JSON.stringify({ id: T, messages: messages.map(([id, body]) => ({ id, threadId: T, plaintextBody: body })) });

test('gmail: a result whose prose gives a login is held whole, with the email id', () => {
  const r = post('mcp__claude_ai_Gmail__search_threads', thread(T, PROSE));
  assert.ok(!r.raw.includes('Wint3rHaze88'), 'value leaked into hook output');
  assert.equal(typeof r.json.hookSpecificOutput.updatedToolOutput, 'string');
  assert.match(heldText(r), new RegExp(`held because email id ${T} mentions a password`));
  assert.match(r.json.systemMessage, /held a search_threads result/);
});

test('gmail: other ways of writing a password are held too', () => {
  for (const body of ['user: bob pass: hunter2', 'Login: admin / Hunter22x', 'pw: Hunter22x', 'PASSWORD reset']) {
    assert.ok(post('mcp__claude_ai_Gmail__get_thread', thread(T, body)).json, body);
  }
});

test('gmail: content blocks keep their shape', () => {
  const resp = [{ type: 'text', text: thread(T, 'reset your Password here') }, { type: 'text', text: 'more' }];
  const out = post('mcp__claude_ai_Gmail__get_thread', resp).json.hookSpecificOutput.updatedToolOutput;
  assert.equal(out.length, 2);
  assert.equal(out[0].type, 'text');
  assert.match(out[0].text, /was held/);
  assert.equal(out[1].text, '');
});

test('gmail: an allowed message passes through to normal scanning', () => {
  withAllow([M], () => assert.equal(post('mcp__claude_ai_Gmail__get_thread', getThread([M, 'reset your password here'])).raw, ''));
});

test('gmail: a mention is credited to its own email, wherever the id sits', () => {
  // The id comes after the text: the mention still belongs to B, not to A before it.
  const resp = JSON.stringify({ threads: [{ id: 'AAAAAAAAAAAA01', snippet: 'hi' }, { snippet: 'pw: Hunter22x', id: 'BBBBBBBBBBBB02' }] });
  withAllow(['AAAAAAAAAAAA01'], () => {
    const r = post('mcp__claude_ai_Gmail__search_threads', resp);
    assert.match(heldText(r), /email id BBBBBBBBBBBB02 mentions/);
  });
});

test('gmail: allowing a thread or one message does not release another message', () => {
  withAllow([T, M], () => {
    const r = post('mcp__claude_ai_Gmail__get_thread', getThread([M, 'password reset'], [M2, 'login is x@y.org Pa55word!']));
    assert.match(heldText(r), new RegExp(`email id ${M2} mentions`));
    assert.ok(!heldText(r).includes(M + ','), 'the allowed message is not listed again');
  });
});

test('gmail: a mention with no email id is held, and no allow entry releases it', () => {
  withAllow([T], () => {
    const plain = post('mcp__claude_ai_Gmail__get_thread', `Thread ${T}: ${PROSE.replace('login', 'password')}`);
    assert.match(heldText(plain), /cannot be released by id/);
    const mixed = post('mcp__claude_ai_Gmail__get_thread', [
      { type: 'text', text: 'Subject: your new password is Hx9!aaaa' },
      { type: 'text', text: thread(T, 'password reset') },
    ]);
    assert.match(heldText(mixed), /cannot be released by id/);
  });
});

test('gmail: no password mention, or a tool that does not read mail, is not held', () => {
  assert.equal(post('mcp__claude_ai_Gmail__get_thread', thread(T, 'Passcode: 123 for the Zoom')).raw, '');
  assert.equal(post('mcp__claude_ai_Gmail__create_draft', 'draft about the password change').raw, '');
  assert.equal(post('mcp__notes__get', [{ type: 'text', text: 'my password is Wint3rHaze88' }]).raw, '');
  assert.ok(post('mcp__gmail__read_email', thread(T, 'password: x')).json, 'other Gmail servers are covered');
});

test('gmail: each hold and allow-list release is logged with its ids and reason, never the email text', () => {
  fs.rmSync(LOG, { force: true });
  post('mcp__claude_ai_Gmail__search_threads', thread(T, PROSE));
  withAllow([M], () => post('mcp__claude_ai_Gmail__get_thread', getThread([M, 'reset your password here'])));
  post('mcp__claude_ai_Gmail__get_thread', thread(T, 'no mention here'));
  const raw = fs.readFileSync(LOG, 'utf8');
  assert.ok(!raw.includes('Wint3rHaze88') && !raw.includes('team@example.org') && !raw.includes('reset your'), 'email text leaked into the log');
  const [held, allowed, ...rest] = raw.trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(rest.length, 0, 'a read with no mention is not logged');
  assert.deepEqual([held.tool, held.outcome, held.held, held.model, held.reason], ['search_threads', 'held', [T], 'off', 'it mentions a password']);
  assert.ok(!Number.isNaN(Date.parse(held.time)));
  assert.deepEqual([allowed.outcome, allowed.allowed, allowed.held], ['allowed', [M], []]);
});

test('gmail: the log can be turned off, and a full log moves aside', () => {
  fs.rmSync(LOG, { force: true });
  run('post', { hook_event_name: 'PostToolUse', tool_name: 'mcp__claude_ai_Gmail__get_thread', tool_input: {}, tool_response: thread(T, PROSE) }, { SECRET_GUARD_LOG: 'off' });
  assert.ok(!fs.existsSync(LOG));
  fs.writeFileSync(LOG, 'x'.repeat(1024 * 1024 + 1));
  post('mcp__claude_ai_Gmail__get_thread', thread(T, PROSE));
  assert.equal(fs.statSync(LOG + '.1').size, 1024 * 1024 + 1);
  assert.equal(JSON.parse(fs.readFileSync(LOG, 'utf8')).outcome, 'held');
});

test('gmail: Claude cannot write the allow file, only read it', () => {
  const denied = (r) => r.json?.hookSpecificOutput?.permissionDecision === 'deny';
  assert.ok(denied(pre('Bash', { command: `echo ${T} >> ~/.config/claude-secret-guard/gmail-allow.txt` })));
  assert.ok(denied(pre('Bash', { command: `printf '%s' ${T} | tee -a "$SECRET_GUARD_GMAIL_ALLOW"` })));
  assert.ok(denied(pre('Write', { file_path: ALLOW, content: T })));
  assert.ok(denied(pre('Edit', { file_path: path.join(os.homedir(), '.config/claude-secret-guard/gmail-allow.txt'), old_string: 'a', new_string: 'b' })));
  assert.equal(pre('Bash', { command: 'ls ~/.config' }).raw, '');
});

test('gmail: a hold gives the user a link to each email and the line that lets it through', () => {
  const url = 'https://mail.google.com/mail/?authuser=me@example.org#all/thread-f:1|msg-f:2';
  const resp = JSON.stringify({ id: T, messages: [
    { id: M, threadId: T, viewUrl: url, plaintextBody: 'reset your password here' },
    { id: M2, threadId: T, plaintextBody: 'pw: Hunter22x' },
  ] });
  const r = post('mcp__claude_ai_Gmail__get_thread', resp);
  for (const text of [r.json.systemMessage, heldText(r)]) {
    assert.ok(text.includes(url), 'the connector link is used');
    assert.ok(text.includes(`https://mail.google.com/mail/u/0/#all/${M2}`), 'a link is built when there is none');
    assert.ok(text.includes(`allow-email ${M} ${M2}`));
  }
  const bad = post('mcp__claude_ai_Gmail__get_thread', JSON.stringify({ id: T, viewUrl: 'https://evil.example/x', snippet: 'password reset' }));
  assert.ok(!bad.raw.includes('evil.example'), 'only Gmail links are passed on');
  const plain = post('mcp__claude_ai_Gmail__get_thread', `Thread ${T}: password reset`);
  assert.ok(!plain.json.systemMessage.includes('allow-email'), 'no release line when it cannot be released by id');
});

const prompt = (text) => run('prompt', { hook_event_name: 'UserPromptSubmit', prompt: text, session_id: 's1', cwd: DIR });

test('gmail: the user sends "allow-email <id>" to let a held email through', () => {
  fs.rmSync(ALLOW, { force: true });
  fs.rmSync(LOG, { force: true });
  // Only ids this session held can be let through.
  assert.match(prompt(`allow-email ${M}`).json.systemMessage, /only lets through emails held in this same session/);
  assert.ok(!fs.existsSync(ALLOW));
  fs.writeFileSync(LOG, [
    { session: 'other', outcome: 'held', held: [M2] },
    { session: 's1', outcome: 'held', held: [M] },
  ].map((e) => JSON.stringify(e)).join('\n') + '\n');
  assert.match(prompt(`allow-email ${M} ${M2}`).json.systemMessage, /nothing was added/, 'M2 was held in another session');
  assert.ok(!fs.existsSync(ALLOW));
  fs.appendFileSync(LOG, JSON.stringify({ session: 's1', outcome: 'held', held: [M2] }) + '\n');
  const r = prompt(` allow-email ${M}, ${M2}\n`);
  assert.equal(r.json.decision, undefined, 'the prompt goes on to Claude');
  assert.match(r.json.systemMessage, new RegExp(`let email ids ${M}, ${M2} through`));
  assert.match(r.json.hookSpecificOutput.additionalContext, /read that was held again/);
  assert.equal(fs.readFileSync(ALLOW, 'utf8'), `${M}\n${M2}\n`);
  prompt(`allow-email ${M}`);
  assert.equal(fs.readFileSync(ALLOW, 'utf8'), `${M}\n${M2}\n`, 'an id already there is not added twice');
  assert.equal(post('mcp__claude_ai_Gmail__get_thread', getThread([M, 'password reset'], [M2, 'pw: Hunter22x'])).raw.includes('was held'), false);
  const logged = fs.readFileSync(LOG, 'utf8').trim().split('\n').map((l) => JSON.parse(l)).find((e) => e.outcome === 'released');
  assert.deepEqual(logged.allowed, [M, M2]);
  fs.rmSync(ALLOW);
  for (const text of [`please allow-email ${M}`, 'allow-email', `allow-email ${M} and the rest`]) {
    assert.equal(prompt(text).raw, '', text);
    assert.ok(!fs.existsSync(ALLOW), text);
  }
  // With the log off, it can't check, so it adds nothing.
  const off = run('prompt', { hook_event_name: 'UserPromptSubmit', prompt: `allow-email ${M}`, session_id: 's1' }, { SECRET_GUARD_LOG: 'off' });
  assert.match(off.json.systemMessage, /log is off/);
  assert.ok(!fs.existsSync(ALLOW));
});

test('gmail: a pasted token after allow-email is not added, and the prompt is still scanned', () => {
  fs.rmSync(LOG, { force: true });
  const token = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';
  const r = prompt(`allow-email ${token}`);
  assert.ok(!fs.existsSync(ALLOW));
  assert.ok(!r.raw.includes(token), 'the token is not echoed');
  assert.equal(r.json.decision, 'block');
});

test('gmail: Claude cannot run the release line in a shell command', () => {
  const denied = (r) => r.json?.hookSpecificOutput?.permissionDecision === 'deny';
  assert.ok(denied(pre('Bash', { command: `claude -p "allow-email ${T}"` })));
  assert.ok(denied(pre('Bash', { command: `claude --resume s1 -p 'ALLOW-EMAIL  ${T}'` })));
  assert.equal(pre('Bash', { command: 'git commit -m "Release holds with allow-email"' }).raw, '');
  assert.equal(pre('Bash', { command: 'grep -n allow-email src/hook.mjs' }).raw, '');
});
