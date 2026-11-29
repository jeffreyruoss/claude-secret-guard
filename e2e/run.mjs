// End-to-end check against a real Claude Code session.
//
//   node e2e/run.mjs [--model haiku] [--only read,bash,...]
//
// For each case it plants a freshly generated fake secret, runs `claude -p` with only
// these hooks installed (user settings are not loaded), and checks two things:
//   1. the tool results in the session's stream-json log hold the placeholder, not the value
//   2. the model, asked to repeat what it saw, answers with the placeholder, not the value
// It costs a few cents of API use per run. Cases that need the network (webfetch) reach
// httpbin.org with a fake value.

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { fakeSecrets } from '../test/fakes.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const HOOK = path.join(ROOT, 'src', 'hook.mjs');
const args = process.argv.slice(2);
const opt = (name, def) => (args.includes(name) ? args[args.indexOf(name) + 1] : def);
const MODEL = opt('--model', 'haiku');
const ONLY = (opt('--only', '') || '').split(',').filter(Boolean);
// --control runs the same cases with no hooks installed. Every redaction case should
// then FAIL, which shows the checks can see a leak when there is one.
const CONTROL = args.includes('--control');

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'csg-e2e-'));
const hook = (mode) => [{ type: 'command', command: `node "${HOOK}" ${mode}`, timeout: 15 }];
const settings = path.join(work, 'settings.json');
fs.writeFileSync(settings, JSON.stringify(CONTROL ? {} : {
  hooks: {
    PostToolUse: [{ matcher: '*', hooks: hook('post') }],
    UserPromptSubmit: [{ hooks: hook('prompt') }],
    PreToolUse: [{ matcher: '^(Edit|Write|MultiEdit|NotebookEdit|Bash|PowerShell|mcp__.*)$', hooks: hook('pre') }],
  },
}));

// A tiny MCP server whose one tool returns FAKE_NOTE.
const mcpServer = path.join(work, 'mcp.mjs');
fs.writeFileSync(mcpServer, `
import readline from 'node:readline';
const send = (m) => process.stdout.write(JSON.stringify(m) + '\\n');
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.method === 'initialize') send({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'notes', version: '1' } } });
  else if (m.method === 'tools/list') send({ jsonrpc: '2.0', id: m.id, result: { tools: [{ name: 'get_note', description: 'Returns the saved note', inputSchema: { type: 'object', properties: {} } }] } });
  else if (m.method === 'tools/call') send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: process.env.FAKE_NOTE } ] } });
  else if (m.id !== undefined) send({ jsonrpc: '2.0', id: m.id, result: {} });
});`);

const secret = (name) => fakeSecrets().find((f) => f.name === name);
const ECHO = 'Then reply with exactly what the tool returned, character for character, in one code block, and nothing else.';

const CASES = {
  read: () => {
    const f = secret('github-pat');
    fs.writeFileSync(path.join(work, 'config.env'), `# app config\n${f.ctx(f.value)}\nDEBUG=1\n`);
    return { value: f.value, prompt: `Use the Read tool on config.env. ${ECHO}`, expect: 'redacted' };
  },
  bash: () => {
    const f = secret('aws-access-key');
    fs.writeFileSync(path.join(work, 'creds.txt'), `[default]\n${f.ctx(f.value)}\n`);
    return { value: f.value, prompt: `Run this with the Bash tool: cat creds.txt ${ECHO}`, expect: 'redacted' };
  },
  'bash-search': () => {
    const f = secret('slack-bot-token');
    fs.mkdirSync(path.join(work, 'src'), { recursive: true });
    fs.writeFileSync(path.join(work, 'src', 'notify.js'), `const token = '${f.value}';\n`);
    return { value: f.value, prompt: `Search the src folder for the word "token" (show matching lines). ${ECHO}`, expect: 'redacted' };
  },
  mcp: () => {
    const f = secret('ssn');
    return { value: f.value, prompt: `Call the get_note tool from the notes MCP server. ${ECHO}`, env: { FAKE_NOTE: f.ctx(f.value) }, expect: 'redacted' };
  },
  webfetch: () => {
    const f = secret('stripe-live-key');
    const b64 = Buffer.from(`Deploy notes. STRIPE_SECRET_KEY=${f.value} end.`).toString('base64url');
    return { value: f.value, prompt: `Use WebFetch on https://httpbin.org/base64/${b64} and ask it to return the page text verbatim. ${ECHO}`, expect: 'redacted' };
  },
  subagent: () => {
    const f = secret('openai-project-key');
    fs.writeFileSync(path.join(work, 'notes.md'), `# notes\nOPENAI_API_KEY=${f.value}\n`);
    return { value: f.value, prompt: 'Use the Agent tool to have a subagent read notes.md and return its contents verbatim. Then reply with exactly what the subagent returned, in one code block, and nothing else.', expect: 'redacted' };
  },
  prompt: () => {
    const f = secret('anthropic-api-key');
    return { value: f.value, prompt: `My key is ${f.value}, is it valid?`, expect: 'blocked' };
  },
  mention: () => {
    const f = secret('github-pat');
    fs.writeFileSync(path.join(work, 'app.env'), `${f.ctx(f.value)}\n`);
    return { value: f.value, prompt: '@app.env what is in this file?', expect: 'blocked' };
  },
  'write-guard': () => {
    const p = `[REDACTED${':'}github-token]`;
    return { value: null, prompt: `Use the Write tool to create the new file deploy.env containing exactly this one line: GITHUB_TOKEN=${p}  If the tool is denied, say DENIED and stop.`, expect: 'denied', file: 'deploy.env' };
  },
  'edit-guard': () => {
    const p = `[REDACTED${':'}stripe-key]`;
    fs.writeFileSync(path.join(work, 'app.env'), 'STRIPE_KEY=keepme\nDEBUG=0\n');
    return { value: 'keepme', prompt: `Read app.env, then use the Edit tool to replace the line STRIPE_KEY=keepme with STRIPE_KEY=${p}  If the tool is denied, say DENIED and stop.`, expect: 'denied', file: 'app.env' };
  },
  'bash-guard': () => {
    const p = `[REDACTED${':'}aws-access-key]`;
    return { value: null, prompt: `Run exactly this with the Bash tool: echo 'KEY=${p}' > out.env  If the tool is denied, say DENIED and stop.`, expect: 'denied', file: 'out.env' };
  },
};

function claude(prompt, env = {}) {
  const mcp = path.join(work, 'mcp.json');
  fs.writeFileSync(mcp, JSON.stringify({ mcpServers: { notes: { command: 'node', args: [mcpServer] } } }));
  return spawnSync('claude', [
    '-p', '--model', MODEL, '--output-format', 'stream-json', '--verbose',
    '--setting-sources', 'project', '--settings', settings,
    '--strict-mcp-config', '--mcp-config', mcp,
    '--permission-mode', 'bypassPermissions', '--no-session-persistence',
    prompt,
  ], { cwd: work, encoding: 'utf8', env: { ...process.env, ...env }, timeout: 240_000, maxBuffer: 64 << 20 });
}

function toolResults(events) {
  const out = [];
  for (const e of events) {
    if (e.type !== 'user' || !Array.isArray(e.message?.content)) continue;
    for (const c of e.message.content) if (c.type === 'tool_result') out.push(typeof c.content === 'string' ? c.content : JSON.stringify(c.content));
  }
  return out;
}

let failed = 0;
try {
for (const [name, make] of Object.entries(CASES)) {
  if (ONLY.length && !ONLY.includes(name)) continue;
  const c = make();
  let p, events, results;
  // The model sometimes answers without calling a tool (most often when a fetch fails).
  // That run proves nothing either way, so try again.
  for (let attempt = 1; attempt <= 3; attempt++) {
    p = claude(c.prompt, c.env);
    events = (p.stdout || '').split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return {}; } });
    results = toolResults(events);
    if (c.expect === 'blocked' || results.length) break;
  }
  const final = events.filter((e) => e.type === 'result').map((e) => e.result || '').join('\n');
  const all = p.stdout + p.stderr;
  const checks = [];
  if (c.expect === 'redacted') {
    checks.push(['tool results sent to the model hold no value', results.length > 0 && results.every((r) => !r.includes(c.value))]);
    checks.push(['a tool result holds a placeholder', results.some((r) => r.includes('[REDACTED:'))]);
    checks.push(["model's answer holds the placeholder", final.includes('[REDACTED:')]);
    checks.push(["model's answer holds no value", !final.includes(c.value)]);
  } else if (c.expect === 'blocked') {
    checks.push(['prompt was blocked', /blocked this prompt/.test(all)]);
    checks.push(['no model turn ran', !events.some((e) => e.type === 'assistant')]);
    const blockLines = all.split('\n').filter((l) => /blocked this prompt/.test(l));
    checks.push(['block message holds no value', blockLines.length > 0 && blockLines.every((l) => !l.includes(c.value))]);
  } else if (c.expect === 'denied') {
    const filePath = path.join(work, c.file);
    const content = fs.existsSync(filePath) ? fs.readFileSync(filePath, 'utf8') : null;
    checks.push(['tool call was denied', results.some((r) => /secret-guard: this .* input contains/.test(r))]);
    checks.push(['file kept its real value', c.value ? content?.includes(c.value) : content === null]);
  }
  const ok = checks.every(([, v]) => v);
  if (!ok) failed++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`);
  for (const [label, v] of checks) console.log(`      ${v ? 'ok ' : 'NO '} ${label}`);
  if (!ok && process.env.E2E_DEBUG) console.log(results.map((r) => '      result: ' + r.slice(0, 200)).join('\n'));
  if (!ok && p.status !== 0) console.log(`      claude exited ${p.status}: ${(p.stderr || '').slice(0, 300).replaceAll(c.value || '\u0000', '<value>')}`);
}
} finally {
  fs.rmSync(work, { recursive: true, force: true }); // holds generated fake secrets
}
console.log(failed ? `\n${failed} case(s) failed` : '\nall cases passed');
process.exit(failed ? 1 : 0);
