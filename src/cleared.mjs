// What the local model has already read and found no credential in, so the same text isn't
// read again: a daily search returns the same emails every day, and a read that ran out of
// time picks up where it stopped when it is made again.
//
//   cleared.txt, next to the guard's config file (the pre hook denies Claude writing there)
//
// One line per text: a SHA-256 of the text (with the model's name and its instructions, so a
// change to either asks again) and the day. Never the text itself, and never a text the model
// found something in.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { CONFIG_FILE } from './local-model.mjs';

const file = () => path.join(path.dirname(CONFIG_FILE), 'cleared.txt'); // a function: the two modules import each other
const KEEP_DAYS = 30;
const MAX_LINES = 5000;
const today = () => Math.floor(Date.now() / 864e5);

/** The texts cleared so far: { has(text), add(text) }, for one model and set of instructions. */
export function clearedTexts(scope) {
  const hash = (text) => crypto.createHash('sha256').update(JSON.stringify([scope, text])).digest('hex');
  let lines = [];
  try { lines = fs.readFileSync(file(), 'utf8').split('\n').filter(Boolean); } catch { /* none yet */ }
  const fresh = lines.filter((l) => today() - Number(l.split(' ')[1]) <= KEEP_DAYS);
  const known = new Set(fresh.map((l) => l.split(' ')[0]));
  return {
    has: (text) => known.has(hash(text)),
    add(text) {
      const h = hash(text);
      if (known.has(h)) return;
      known.add(h);
      try {
        if (lines.length > MAX_LINES) {
          const tmp = `${file()}.${crypto.randomBytes(4).toString('hex')}.tmp`;
          fs.writeFileSync(tmp, fresh.slice(-MAX_LINES / 2).join('\n') + '\n', { mode: 0o600 });
          fs.renameSync(tmp, file());
          lines = [];
        }
        fs.appendFileSync(file(), `${h} ${today()}\n`, { mode: 0o600 });
      } catch { /* it is only read again next time */ }
    },
  };
}
