// Wall-clock latency of the PostToolUse hook, measured the way Claude Code runs it:
// a fresh `node src/hook.mjs post` process per call, JSON on stdin.
//
//   node bench/latency.mjs [runs]

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { fakeSecrets } from '../test/fakes.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const HOOK = path.join(ROOT, 'src', 'hook.mjs');
const runs = Number(process.argv[2] || 40);

// Realistic text: this repo's own source files, repeated to size, plus log lines.
const code = ['src/detect.mjs', 'src/hook.mjs', 'test/fakes.mjs'].map((f) => fs.readFileSync(path.join(ROOT, f), 'utf8')).join('\n');
const log = Array.from({ length: 400 }, (_, i) => `2026-11-29T10:${String(i % 60).padStart(2, '0')}:00Z INFO request ${i} GET /api/items/${i * 7} 200 ${i % 90}ms`).join('\n');
const sized = (src, n) => src.repeat(Math.ceil(n / src.length)).slice(0, n);
const secret = () => { const f = fakeSecrets()[2]; return f.ctx(f.value); };

const cases = [
  ['Bash, 2 KB log', 'Bash', (s) => ({ stdout: sized(log, 2000) + s, stderr: '', interrupted: false, isImage: false })],
  ['Bash, 30 KB log (output cap)', 'Bash', (s) => ({ stdout: sized(log, 30000) + s, stderr: '', interrupted: false, isImage: false })],
  ['Read, 10 KB code', 'Read', (s) => ({ type: 'text', file: { filePath: '/x/a.mjs', content: sized(code, 10000) + s, numLines: 300, startLine: 1, totalLines: 300 } })],
  ['Read, 60 KB code', 'Read', (s) => ({ type: 'text', file: { filePath: '/x/b.mjs', content: sized(code, 60000) + s, numLines: 2000, startLine: 1, totalLines: 2000 } })],
  ['MCP, 5 KB text', 'mcp__x__get', (s) => [{ type: 'text', text: sized(log, 5000) + s }]],
];

function time(tool, response) {
  const input = JSON.stringify({ hook_event_name: 'PostToolUse', tool_name: tool, tool_input: {}, tool_response: response });
  const t = performance.now();
  const p = spawnSync(process.execPath, [HOOK, 'post'], { input, encoding: 'utf8' });
  const ms = performance.now() - t;
  if (p.status !== 0) throw new Error(`hook exited ${p.status}`);
  return ms;
}

const pct = (xs, p) => xs.slice().sort((a, b) => a - b)[Math.min(xs.length - 1, Math.floor((p / 100) * xs.length))];
console.log(`${runs} runs per case, node ${process.version}\n`);
console.log('case'.padEnd(32) + 'secret'.padEnd(8) + 'p50'.padStart(8) + 'p95'.padStart(8) + 'max'.padStart(8));
for (const [name, tool, make] of cases) {
  for (const withSecret of [false, true]) {
    const xs = [];
    for (let i = 0; i < runs; i++) xs.push(time(tool, make(withSecret ? '\n' + secret() + '\n' : '')));
    console.log(name.padEnd(32) + (withSecret ? 'yes' : 'no').padEnd(8) + [50, 95, 100].map((p) => `${pct(xs, p).toFixed(0)}ms`.padStart(8)).join(''));
  }
}
