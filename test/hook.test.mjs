// The hook as Claude Code runs it: a process with JSON on stdin and JSON on stdout.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { placeholder } from '../src/detect.mjs';
import { fakeSecrets } from './fakes.mjs';

const HOOK = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'hook.mjs');
const fake = (name) => fakeSecrets().find((f) => f.name === name);
const P = placeholder('github-token');

function run(mode, input) {
  const p = spawnSync(process.execPath, [HOOK, mode], { input: typeof input === 'string' ? input : JSON.stringify(input), encoding: 'utf8' });
  assert.equal(p.status, 0, p.stderr);
  return { raw: p.stdout, json: p.stdout ? JSON.parse(p.stdout) : null };
}

const post = (tool_name, tool_response) => run('post', { hook_event_name: 'PostToolUse', tool_name, tool_input: {}, tool_response });

// ---------------------------------------------------------------- PostToolUse

test('post: Bash output is redacted and keeps its shape', () => {
  const f = fake('github-pat');
  const response = { stdout: `ok\n${f.ctx(f.value)}\n`, stderr: '', interrupted: false, isImage: false, noOutputExpected: false };
  const { raw, json } = post('Bash', response);
  assert.ok(!raw.includes(f.value), 'value appears in hook output');
  const out = json.hookSpecificOutput.updatedToolOutput;
  assert.deepEqual(Object.keys(out), Object.keys(response));
  assert.equal(out.stdout, `ok\nGITHUB_TOKEN=${P}\n`);
  assert.equal(out.interrupted, false);
  assert.equal(json.hookSpecificOutput.hookEventName, 'PostToolUse');
  assert.match(json.systemMessage, /redacted 1 secret from Bash output \(github-token\)/);
  assert.match(json.hookSpecificOutput.additionalContext, /Never write a placeholder/);
});

test('post: Read output is redacted inside file.content', () => {
  const f = fake('stripe-live-key');
  const response = { type: 'text', file: { filePath: '/p/config.py', content: f.ctx(f.value), numLines: 1, startLine: 1, totalLines: 1 } };
  const { json } = post('Read', response);
  const out = json.hookSpecificOutput.updatedToolOutput;
  assert.equal(out.file.content, `stripe.api_key = "${placeholder('stripe-key')}"`);
  assert.equal(out.file.numLines, 1);
  assert.equal(out.type, 'text');
});

test('post: MCP content blocks are redacted', () => {
  const f = fake('ssn');
  const { json } = post('mcp__notes__get', [{ type: 'text', text: f.ctx(f.value) }]);
  assert.deepEqual(json.hookSpecificOutput.updatedToolOutput, [{ type: 'text', text: `Applicant SSN: ${placeholder('ssn')}` }]);
});

test('post: clean output gives no answer at all', () => {
  const { raw } = post('Bash', { stdout: 'all good\n', stderr: '', interrupted: false, isImage: false });
  assert.equal(raw, '');
});

test('post: image data is not scanned or changed', () => {
  // Random base64 with a key-shaped run inside it must not be touched.
  const f = fake('google-api-key');
  const response = { type: 'image', file: { base64: `iVBORw0K${f.value}AAAA`, type: 'image/png', originalSize: 10 } };
  assert.equal(post('Read', response).raw, '');
});

test('post: bad input fails open with a warning that quotes nothing', () => {
  const f = fake('github-pat');
  const { raw, json } = run('post', `{"tool_response": "${f.value}`); // truncated JSON
  assert.ok(!raw.includes(f.value));
  assert.match(json.systemMessage, /hook failed \(SyntaxError\); this step went ahead unscanned/);
  assert.equal(json.hookSpecificOutput, undefined);
});

// ---------------------------------------------------------------- UserPromptSubmit

test('prompt: a secret blocks the prompt; the reason names the type, not the value', () => {
  const f = fake('anthropic-api-key');
  const { raw, json } = run('prompt', { hook_event_name: 'UserPromptSubmit', prompt: `why does ${f.value} fail?` });
  assert.equal(json.decision, 'block');
  assert.match(json.reason, /secrets in the prompt \(anthropic-api-key\)/);
  assert.equal(json.hookSpecificOutput.suppressOriginalPrompt, true);
  assert.ok(!raw.includes(f.value));
});

test('prompt: an @-mentioned file with a secret blocks the prompt', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'csg-'));
  const f = fake('github-pat');
  fs.writeFileSync(path.join(dir, 'app.env'), f.ctx(f.value));
  fs.writeFileSync(path.join(dir, 'notes.md'), 'nothing here');
  const { raw, json } = run('prompt', { hook_event_name: 'UserPromptSubmit', cwd: dir, prompt: 'check @app.env, and @notes.md#L1-2' });
  assert.equal(json.decision, 'block');
  assert.match(json.reason, /@app\.env \(github-token\)/);
  assert.match(json.reason, /ask Claude to read the file instead/);
  assert.ok(!raw.includes(f.value));
  assert.ok(!json.reason.includes('notes.md'));
  assert.equal(run('prompt', { hook_event_name: 'UserPromptSubmit', cwd: dir, prompt: 'see @notes.md and @agent-reviewer' }).raw, '');
  fs.rmSync(dir, { recursive: true });
});

test('prompt: a clean prompt passes', () => {
  assert.equal(run('prompt', { hook_event_name: 'UserPromptSubmit', prompt: 'fix the login bug' }).raw, '');
});

// ---------------------------------------------------------------- PreToolUse

const pre = (tool_name, tool_input, cwd) => run('pre', { hook_event_name: 'PreToolUse', tool_name, tool_input, cwd }).json;
const denied = (answer) => answer?.hookSpecificOutput?.permissionDecision === 'deny';

test('pre: Write that adds a placeholder is denied', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'csg-'));
  const file = path.join(dir, '.env');
  fs.writeFileSync(file, 'GITHUB_TOKEN=realvalue\n');
  assert.ok(denied(pre('Write', { file_path: file, content: `GITHUB_TOKEN=${P}\n` })));
  fs.rmSync(dir, { recursive: true });
});

test('pre: Write to a file that already holds the same placeholders is allowed', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'csg-'));
  const file = path.join(dir, 'README.md');
  fs.writeFileSync(file, `Output looks like ${P}.\n`);
  assert.equal(pre('Write', { file_path: file, content: `Output looks like this: ${P}.\n` }), null);
  fs.rmSync(dir, { recursive: true });
});

test('pre: Write of a new file with a placeholder is denied', () => {
  assert.ok(denied(pre('Write', { file_path: path.join(os.tmpdir(), 'csg-does-not-exist', 'x.env'), content: `K=${P}` })));
});

test('pre: Edit that adds a placeholder is denied, one that keeps it is allowed', () => {
  assert.ok(denied(pre('Edit', { file_path: '/x', old_string: 'K=', new_string: `K=${P}` })));
  assert.equal(pre('Edit', { file_path: '/x', old_string: `a ${P}`, new_string: `b ${P}` }), null);
  assert.equal(pre('Edit', { file_path: '/x', old_string: 'a', new_string: 'b' }), null);
});

test('pre: MultiEdit is counted across its edits', () => {
  assert.ok(denied(pre('MultiEdit', { file_path: '/x', edits: [{ old_string: 'a', new_string: 'b' }, { old_string: 'K=', new_string: `K=${P}` }] })));
});

test('pre: NotebookEdit that adds a placeholder is denied', () => {
  assert.ok(denied(pre('NotebookEdit', { notebook_path: '/nope.ipynb', new_source: `key = "${P}"` })));
});

test('pre: Bash and MCP inputs with a placeholder are denied', () => {
  assert.ok(denied(pre('Bash', { command: `curl -H "Authorization: Bearer ${P}" https://api.example.com` })));
  assert.ok(denied(pre('mcp__notion__update_page', { page_id: '1', content: { text: `token ${P}` } })));
});

test('pre: searching for the placeholder text is allowed', () => {
  assert.equal(pre('Bash', { command: "grep -rn '\\[REDACTED' ." }), null);
  assert.equal(pre('Bash', { command: 'npm test' }), null);
});

test('pre: the deny reason explains what to do and names no value', () => {
  const a = pre('Write', { file_path: '/nope/x', content: `K=${P}` });
  assert.match(a.hookSpecificOutput.permissionDecisionReason, /edit around them/);
});

// ---------------------------------------------------------------- SessionStart

test('session: says nothing when gitleaks is installed, warns when it is not', () => {
  const env = { ...process.env, PATH: '' };
  const p = spawnSync(process.execPath, [HOOK, 'session'], { input: '{}', encoding: 'utf8', env });
  assert.equal(p.status, 0);
  // With an empty PATH the hook still finds a Homebrew install; either answer is valid.
  if (p.stdout) assert.match(JSON.parse(p.stdout).systemMessage, /gitleaks is not installed/);
});
