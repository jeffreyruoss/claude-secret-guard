// A record of what the guard decided about each Gmail read that mentions a password: held,
// passed on, blanked out or let through by the allow list, and why, with how long each
// local-model read took. One JSON object per line.
//
// Never email text or a credential: only email ids, sizes, timings and the guard's own reasons.
//
//   macOS:  ~/Library/Logs/claude-secret-guard/gmail.jsonl
//   other:  $XDG_STATE_HOME (or ~/.local/state)/claude-secret-guard/gmail.jsonl
//   SECRET_GUARD_LOG sets another file, or "off" turns the log off.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const MAX_BYTES = 1024 * 1024; // then the file moves to <file>.1, replacing the older one

function defaultFile() {
  const base = process.platform === 'darwin'
    ? path.join(os.homedir(), 'Library', 'Logs')
    : process.env.XDG_STATE_HOME || path.join(os.homedir(), '.local', 'state');
  return path.join(base, 'claude-secret-guard', 'gmail.jsonl');
}

export const LOG_FILE = process.env.SECRET_GUARD_LOG || defaultFile();

/** The email ids this session held, read back from the log (and the moved-aside one), or
 *  null when the log is off. */
export function heldIn(session) {
  if (LOG_FILE === 'off') return null;
  const ids = new Set();
  if (!session) return ids;
  for (const file of [LOG_FILE + '.1', LOG_FILE]) {
    let text;
    try { text = fs.readFileSync(file, 'utf8'); } catch { continue; }
    for (const line of text.split('\n')) {
      let e;
      try { e = JSON.parse(line); } catch { continue; }
      if (e?.session === session && e.outcome === 'held' && Array.isArray(e.held)) for (const id of e.held) ids.add(id);
    }
  }
  return ids;
}

/** Appends one entry. Never throws: a log that can't be written must not change a decision. */
export function logEvent(entry) {
  if (LOG_FILE === 'off') return;
  try {
    fs.mkdirSync(path.dirname(LOG_FILE), { recursive: true });
    try { if (fs.statSync(LOG_FILE).size > MAX_BYTES) fs.renameSync(LOG_FILE, LOG_FILE + '.1'); } catch { /* new file */ }
    fs.appendFileSync(LOG_FILE, JSON.stringify({ time: new Date().toISOString(), ...entry }) + '\n');
  } catch { /* fail open */ }
}
