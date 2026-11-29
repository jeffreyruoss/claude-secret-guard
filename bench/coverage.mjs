// Detection coverage on generated fake secrets and decoys, for each detector.
//
//   node bench/coverage.mjs [rounds]
//
// Prints counts and type names only, never values.

import { findGitleaks, redact } from '../src/detect.mjs';
import { decoys, fakeSecrets } from '../test/fakes.mjs';

const rounds = Number(process.argv[2] || 20);
const gitleaks = findGitleaks();
const modes = { builtin: { gitleaks: null }, ...(gitleaks ? { gitleaks: { gitleaks, builtinOff: true }, both: { gitleaks } } : {}) };

const found = {}; // name -> mode -> hits
const falseHits = {}; // mode -> count
for (let r = 0; r < rounds; r++) {
  for (const f of fakeSecrets()) {
    const text = f.ctx(f.value);
    for (const [mode, opts] of Object.entries(modes)) {
      const out = mode === 'gitleaks' ? gitleaksOnly(text, opts.gitleaks) : redact(text, opts).text;
      const ok = !out.includes(f.value) && !leaksPart(out, f.value);
      found[f.name] ??= { builtinExpected: f.builtin };
      found[f.name][mode] = (found[f.name][mode] || 0) + (ok ? 1 : 0);
    }
  }
  for (const d of decoys()) {
    for (const [mode, opts] of Object.entries(modes)) {
      const out = mode === 'gitleaks' ? gitleaksOnly(d, opts.gitleaks) : redact(d, opts).text;
      if (out !== d) falseHits[mode] = (falseHits[mode] || 0) + 1;
    }
  }
}

// A multi-line value (private key) counts as leaked if any 20-char piece of it survives.
function leaksPart(out, value) {
  const core = value.replace(/-----[A-Z ]+-----/g, '').replace(/\\n|\s/g, '');
  for (let i = 0; i + 20 <= core.length; i += 20) if (out.replace(/\\n|\s/g, '').includes(core.slice(i, i + 20))) return true;
  return false;
}

import { runGitleaks } from '../src/detect.mjs';
function gitleaksOnly(text, bin) {
  let out = text;
  for (const f of runGitleaks(text, { bin })) if (f.secret.length >= 6) out = out.split(f.secret).join('[X]');
  return out;
}

const cols = Object.keys(modes);
console.log(`gitleaks: ${gitleaks ? 'yes' : 'not installed'}; ${rounds} rounds\n`);
console.log(['type'.padEnd(22), ...cols.map((c) => c.padStart(9))].join(''));
const totals = Object.fromEntries(cols.map((c) => [c, 0]));
for (const [name, row] of Object.entries(found)) {
  console.log([`${name}${row.builtinExpected ? '' : ' *'}`.padEnd(22), ...cols.map((c) => `${row[c]}/${rounds}`.padStart(9))].join(''));
  for (const c of cols) totals[c] += row[c];
}
const n = Object.keys(found).length * rounds;
console.log(['caught'.padEnd(22), ...cols.map((c) => `${((100 * totals[c]) / n).toFixed(0)}%`.padStart(9))].join(''));
console.log(['decoys changed'.padEnd(22), ...cols.map((c) => `${falseHits[c] || 0}/${decoys().length * rounds}`.padStart(9))].join(''));
console.log('\n* = left to gitleaks by design (no built-in pattern)');
