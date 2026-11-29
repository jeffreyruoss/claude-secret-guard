#!/usr/bin/env node
// Claude Code hook entry point.
//
//   node hook.mjs post     PostToolUse: redact secrets in tool output before Claude sees it
//   node hook.mjs prompt   UserPromptSubmit: block a prompt that contains a secret, or
//                          @-mentions a file that does
//   node hook.mjs pre      PreToolUse: deny edits and commands that would write a placeholder
//   node hook.mjs session  SessionStart: warn when gitleaks is missing
//
// Reads the hook's JSON from stdin and prints the hook's JSON answer on stdout.
// It fails open: if anything goes wrong, the action goes ahead and the user sees a
// warning. Messages name secret types only, never values.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { countPlaceholders, describeCounts, findGitleaks, redactStrings } from './detect.mjs';

const NAME = 'secret-guard';

// String leaves that hold binary data, not text (Read returns images as base64).
const SKIP_KEYS = new Set(['base64']);

/** Every string in a JSON value, depth first. */
function collectStrings(value, out = []) {
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) value.forEach((v) => collectStrings(v, out));
  else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) if (!SKIP_KEYS.has(k)) collectStrings(v, out);
  }
  return out;
}

/** The same JSON value with each string replaced by next(), in collectStrings order. */
function replaceStrings(value, next) {
  if (typeof value === 'string') return next();
  if (Array.isArray(value)) return value.map((v) => replaceStrings(v, next));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, SKIP_KEYS.has(k) ? v : replaceStrings(v, next)]));
  }
  return value;
}

function postToolUse(input) {
  const response = input.tool_response;
  if (response?.isImage === true) return null; // Bash returned an image as base64
  const strings = collectStrings(response);
  if (!strings.length) return null;
  const { strings: redacted, counts, warning } = redactStrings(strings);
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  const warn = warning ? `${NAME}: ${warning}.` : null;
  if (!total) return warn ? { systemMessage: warn } : null;
  let i = 0;
  const updated = replaceStrings(response, () => redacted[i++]);
  const what = describeCounts(counts);
  return {
    systemMessage: [`${NAME}: redacted ${total} secret${total > 1 ? 's' : ''} from ${input.tool_name} output (${what}).`, warn].filter(Boolean).join(' '),
    hookSpecificOutput: {
      hookEventName: 'PostToolUse',
      updatedToolOutput: updated,
      additionalContext:
        `${NAME} replaced ${total} secret value${total > 1 ? 's' : ''} in this tool output with ` +
        `[REDACTED:<type>] placeholders (${what}). The real values are still in place where the output ` +
        `came from. Never write a placeholder into a file, command or tool input: it would overwrite ` +
        `the real value. Edit around those lines, or ask the user to change them.`,
    },
  };
}

const MAX_MENTION_BYTES = 2 * 1024 * 1024;

/** Files named with @ in the prompt. Claude Code attaches their contents directly,
 *  without any tool call, so PostToolUse never sees them. */
function mentionedFiles(prompt, cwd) {
  const files = [];
  for (const m of prompt.matchAll(/(?:^|\s)@("[^"\n]{1,500}"|[^\s"]{1,500})/g)) {
    const ref = m[1].replace(/^"|"$/g, '').replace(/[),.;:!?]+$/, '').replace(/#L\d+(?:-\d+)?$/, '');
    const file = path.resolve(cwd || '.', ref.startsWith('~/') ? path.join(os.homedir(), ref.slice(2)) : ref);
    try {
      const st = fs.statSync(file);
      if (st.isFile() && st.size <= MAX_MENTION_BYTES) files.push({ ref, file });
    } catch { /* not a file: an agent, an MCP resource, a folder, or a typo */ }
  }
  return files;
}

function userPromptSubmit(input) {
  if (typeof input.prompt !== 'string') return null;
  const mentions = mentionedFiles(input.prompt, input.cwd);
  const texts = [input.prompt, ...mentions.map((m) => { try { return fs.readFileSync(m.file, 'utf8'); } catch { return ''; } })];
  // One scan per text, so the message can say where each secret is.
  const found = [];
  let warning = null;
  texts.forEach((t, i) => {
    const r = redactStrings([t]);
    warning ||= r.warning;
    const what = describeCounts(r.counts);
    if (what) found.push(i === 0 ? `the prompt (${what})` : `@${mentions[i - 1].ref} (${what})`);
  });
  if (!found.length) return warning ? { systemMessage: `${NAME}: ${warning}.` } : null;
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

function readCount(file, cwd) {
  if (typeof file !== 'string' || !file) return 0;
  try { return countPlaceholders(fs.readFileSync(path.resolve(cwd || '.', file), 'utf8')); } catch { return 0; }
}

function sumStrings(value) {
  return collectStrings(value).reduce((n, s) => n + countPlaceholders(s), 0);
}

/** How many placeholders the call adds. Text that already contains placeholders (docs,
 *  this project's own tests) can still be edited as long as no new ones appear. */
function placeholdersAdded(tool, ti, cwd) {
  switch (tool) {
    case 'Edit':
      return countPlaceholders(ti.new_string) - countPlaceholders(ti.old_string);
    case 'MultiEdit':
      return (ti.edits || []).reduce((n, e) => n + countPlaceholders(e.new_string) - countPlaceholders(e.old_string), 0);
    case 'Write':
      return countPlaceholders(ti.content) - readCount(ti.file_path, cwd);
    case 'NotebookEdit':
      return countPlaceholders(ti.new_source) - readCount(ti.notebook_path, cwd);
    default:
      // Bash and MCP tools: any placeholder in the input is a fake value about to be used.
      return sumStrings(ti);
  }
}

function preToolUse(input) {
  const tool = input.tool_name || '';
  const ti = input.tool_input || {};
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
    answer = handler(JSON.parse(await readStdin()));
  } catch (e) {
    // Error messages can quote their input (JSON.parse does), so report the type only.
    answer = { systemMessage: `${NAME}: hook failed (${e?.name || 'error'}); this step went ahead unscanned.` };
  }
  if (answer) process.stdout.write(JSON.stringify(answer));
}

main();
