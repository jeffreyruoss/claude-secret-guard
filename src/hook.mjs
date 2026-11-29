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
import { PLACEHOLDER_RE, countPlaceholders, describeCounts, findGitleaks, redactStrings } from './detect.mjs';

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

function postToolUse(input) {
  const { box, slots } = stringSlots(input.tool_response);
  if (!slots.length) return null;
  const { strings: redacted, counts, warning } = redactStrings(slots.map(([o, k]) => o[k]));
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  const warn = warning ? `${NAME}: ${warning}.` : null;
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
