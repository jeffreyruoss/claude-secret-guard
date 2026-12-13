// Find secrets in text and replace them with typed placeholders.
//
// Two detectors:
//   1. Built-in patterns (always on): a short list of high-confidence token formats,
//      private key blocks, and structured personal data (SSNs, Luhn-checked card numbers).
//   2. gitleaks (when installed): ~200 maintained rules for other providers.
//
// Secret values never leave this module except as the redacted text. Nothing here
// logs, prints or stores a value.
//
// ReDoS: every pattern below has bounded quantifiers and no nested ambiguous
// repetition, and test/redos.test.mjs times each one on adversarial input.

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));

// Built with a template so this file never contains a literal placeholder.
export const placeholder = (type) => `[REDACTED:${type}]`;
export const PLACEHOLDER_RE = /\[REDACTED:[a-z0-9-]{1,60}\]/g;

export function countPlaceholders(text) {
  return typeof text === 'string' ? (text.match(PLACEHOLDER_RE) || []).length : 0;
}

// Well-known test card numbers from payment provider docs. Redacting them only gets in
// the way of payments development.
const TEST_CARDS = new Set([
  '4242424242424242', '4000056655665556', '4111111111111111', '4012888888881881',
  '4000000000000002', '4000000000009995', '4000000000000077', '4000002500003155',
  '5555555555554444', '5200828282828210', '5105105105105100', '2223003122003222',
  '378282246310005', '371449635398431', '6011111111111117', '6011000990139424',
  '3056930009020004', '36227206271667', '3566002020360505', '6200000000000005',
]);

export function luhn(digits) {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = digits.charCodeAt(digits.length - 1 - i) - 48;
    if (i % 2) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  }
  return sum % 10 === 0;
}

const CARD_WORDS = /card|\bcc|\bpan\b|visa|amex|master|discover|credit|debit|payment/i;

// Issuer prefix, length and Luhn. A bare digit run (no spaces or dashes) also needs a
// card word just before it, because random seeds and IDs of the same length are common.
function looksLikeCard(value, text, index) {
  if (!/[ -]/.test(value) && !CARD_WORDS.test(text.slice(Math.max(0, index - 40), index))) return false;
  const d = value.replace(/[ -]/g, '');
  if (/^(\d)\1+$/.test(d) || TEST_CARDS.has(d)) return false;
  const n = d.length;
  // 17- to 19-digit cards exist but are rare, and long numeric IDs are common in tool
  // output, so those lengths are left out.
  const ok =
    (/^4/.test(d) && (n === 13 || n === 16)) ||                                   // Visa
    (/^(5[1-5]|2(2[2-9]|[3-6]\d|7[01]|720))/.test(d) && n === 16) ||              // Mastercard
    (/^3[47]/.test(d) && n === 15) ||                                              // Amex
    (/^(6011|65|64[4-9])/.test(d) && n === 16) ||                                  // Discover
    (/^35(2[89]|[3-8]\d)/.test(d) && n === 16) ||                                 // JCB
    (/^3(0[0-5]|[689])/.test(d) && (n === 14 || n === 16));                       // Diners
  return ok && luhn(d);
}

const RULES = [
  { type: 'aws-access-key', re: /\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b/g, skip: (v) => v.endsWith('EXAMPLE') },
  {
    type: 'aws-secret-key', group: 1,
    // Also the AWS CLI's JSON output: "SecretAccessKey": "…".
    re: /\b(?:aws_?)?secret_?access_?key["']?[^\S\n]{0,5}[:=][^\S\n]{0,5}["']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])/gi,
  },
  { type: 'github-token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{80,255})\b/g },
  { type: 'anthropic-api-key', re: /\bsk-ant-[a-z]{2,10}\d{0,4}-[A-Za-z0-9_-]{20,300}/g },
  { type: 'openai-api-key', re: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,300}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/g },
  { type: 'stripe-key', re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,255}\b/g },
  { type: 'stripe-webhook-secret', re: /\bwhsec_[A-Za-z0-9+/]{24,255}(?![A-Za-z0-9+/])/g },
  {
    // A heartbeat ping URL works for anyone who has it. "\/" is JSON escaping (MCP output),
    // %2F is a URL passed as a query or form parameter.
    type: 'betterstack-heartbeat', group: 1,
    re: /\b(?:[a-z0-9-]{1,30}\.)?(?:betterstack|betteruptime)\.com(?:\\?\/|%2[Ff])api(?:\\?\/|%2[Ff])v1(?:\\?\/|%2[Ff])heartbeat(?:\\?\/|%2[Ff])([A-Za-z0-9]{12,128})(?![A-Za-z0-9])/g,
  },
  {
    // The shared secret of an authenticator-app (TOTP) setup: QR-code URIs. The label may
    // hold spaces; "&" may be HTML-escaped (&amp;) or JSON-escaped (&).
    type: 'totp-secret', group: 1,
    re: /\botpauth:(?:\\?\/|%2[Ff]){2}[th]otp(?:\\?\/|%2[Ff])[^\n?"<>]{0,300}\?(?:[^\s"'<>&\\]{0,200}(?:&(?:amp;)?|\\u0026)){0,10}secret=([A-Za-z2-7]{16,128})(?![A-Za-z0-9])/gi,
  },
  {
    // The same secret stored under a name that says so, e.g. WordPress usermeta
    // `_two_factor_totp_key<TAB>VALUE`, `"otp_secret": "VALUE"`, `| mfa_seed      | VALUE |`
    // (padded table), or mysql \G output (`meta_key: …totp_key` then `meta_value: VALUE`).
    // Uppercase base32 only, as authenticator libraries write it: lowercase or mixed-case
    // values are usually words or identifiers (`base32encodedvalue`, `generateTotpKey2`).
    type: 'totp-secret', group: 1,
    re: /(?:totp|hotp|(?<![a-z])otp|2fa|mfa|two[_-]?factor|authenticator)[A-Za-z0-9_-]{0,30}?(?:key|secret|seed)["']?(?:[^\S\n]{0,64}(?:[:=|,]|=>)[^\S\n]{0,5}|\t|\r?\n[^\S\n]{0,30}[A-Za-z_]{1,30}:[^\S\n]{0,5})["']?([A-Za-z2-7]{16,128})(?![A-Za-z0-9+/_-])/gi,
    skip: (v) => /[a-z]/.test(v),
  },
  {
    // A secret custom header in a curl command, a replayed request or a quoted header map:
    // `-H 'X-Health-Key: VALUE'`, `"X-Api-Key": "VALUE"`. The value needs letters and
    // digits, so names and placeholders pass; a bare (unquoted) value in a quoted map is
    // left alone because it is usually a variable (`'X-Api-Key': process.env.KEY_2`).
    type: 'secret-header', group: 1,
    re: /\bX-[A-Za-z0-9-]{0,40}(?:Key|Token|Secret)(?::[^\S\n]{0,5}|["'][^\S\n]{0,5}:[^\S\n]{0,5}["'])([A-Za-z0-9_\-+/=.~]{16,8192})(?![A-Za-z0-9_\-+/=.~])/gi,
    skip: (v) => !/\d/.test(v) || !/[A-Za-z]/.test(v) || /^(?:your|example|x+$)/i.test(v),
  },
  { type: 'slack-token', re: /\bxox[abposr]-[A-Za-z0-9-]{10,255}/g },
  { type: 'slack-webhook', re: /https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9/_-]{20,200}/g },
  { type: 'google-api-key', re: /\bAIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/g },
  {
    // Only the password part of scheme://user:password@host. The password may hold an
    // unencoded "@": the match runs to the last "@" before the path.
    type: 'url-password',
    re: /\b[a-zA-Z][a-zA-Z0-9+.-]{1,30}:\/\/[^\s:/@]{0,100}:([^\s/]{1,200})@/g, group: 1,
    skip: (v) => v.length < 6 || /["'\\]/.test(v) || /^(?:[$<{%*]|x+$|(?:password|passwd|secret|changeme|example)$)/i.test(v),
  },
  { type: 'ssn', re: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g },
  { type: 'card-number', re: /(?<![\w.-])(?:\d[ -]?){12,15}\d(?![\w-]|\.\d)/g, check: looksLikeCard },
];

// Presigned URLs (AWS SigV4: S3, R2 and the like). The access key id sits in the
// credential scope, X-Amz-Credential=<key id>/<yyyymmdd>/<region>/<service>/aws4_request,
// with the slashes written as "/", "%2F" or "\/". A key id is an identifier, not a secret
// (the secret key never appears in a presigned URL), and the URL only works byte for
// byte, so it is left alone by every detector. Key ids anywhere else are still redacted.
// In long outputs (from ~80 KB) gitleaks' generic rule also flags pieces of a URL's
// session token or credential scope where its input chunks are cut, or the token after
// percent-decoding it (which falls back to redacting every long token on the line). So
// within a whole presigned URL, gitleaks findings are dropped too. The built-in patterns
// still apply there, so a known token format written into the URL is still redacted.
const SCOPE_SEP = String.raw`(?:\\?/|%2[Ff])`;
const PRESIGNED_KEY_ID = new RegExp(String.raw`[Xx]-[Aa]mz-[Cc]redential=([A-Z0-9]{16,128})(?=${SCOPE_SEP}\d{8}${SCOPE_SEP}[a-z0-9-]{1,30}${SCOPE_SEP}[a-z0-9-]{1,30}${SCOPE_SEP}aws4_request)`, 'g');
// A URL up to whitespace, a quote or a bracket; "\/" counts as part of it (JSON escaping).
const URL_RE = /https?:(?:\\?\/){2}(?:[^\s"'<>`\\]|\\\/){1,16384}/g;

/** Allowed ranges over the text: [{ start, end, kind }]. kind 'key-id': no finding inside
 *  it is redacted. kind 'url': a whole presigned URL, where gitleaks findings are dropped
 *  and built-in ones are kept. */
export function allowedSpans(text) {
  const keyIds = [];
  for (const m of text.matchAll(PRESIGNED_KEY_ID)) {
    const end = m.index + m[0].length;
    keyIds.push({ start: end - m[1].length, end, kind: 'key-id' });
  }
  if (!keyIds.length) return keyIds;
  const spans = [...keyIds];
  for (const m of text.matchAll(URL_RE)) {
    const start = m.index, end = start + m[0].length;
    if (/[?&]X-Amz-Signature=[0-9a-f]{64}/.test(m[0]) && keyIds.some((k) => k.start > start && k.end <= end)) {
      spans.push({ start, end, kind: 'url' });
    }
  }
  return spans;
}

const PEM_BEGIN = /-----BEGIN[ A-Z0-9]{0,40}PRIVATE KEY(?: BLOCK)?-----/g;
// Body of a PEM block, one line per repeat: base64, or a header such as
// "Proc-Type: 4,ENCRYPTED". Lines are split by newlines, spaces, or the literal "\n"
// escapes found when a key sits inside a JSON string. Prose stops at its punctuation.
const SEP = String.raw`(?:\r?\n|(?:\\r)?\\n|[ \t])`;
const PEM_BODY = new RegExp(String.raw`(?:${SEP}{1,4}(?:[A-Za-z0-9+/=]{1,4096}|[A-Za-z][A-Za-z-]{0,39}:[^\n\\]{0,200})){0,600}`, 'y');
const PEM_END = new RegExp(String.raw`${SEP}{0,4}-----END[ A-Z0-9]{0,40}PRIVATE KEY(?: BLOCK)?-----`, 'y');
const KEY_LINE = /[A-Za-z0-9+/]{40}/;

function privateKeySpans(text, spans) {
  let after = 0; // end of the last key found; a BEGIN inside it is part of that key
  for (const m of text.matchAll(PEM_BEGIN)) {
    if (m.index < after) continue;
    PEM_BODY.lastIndex = m.index + m[0].length;
    const body = PEM_BODY.exec(text)[0];
    // A header with no key material after it is code or docs that mention the format.
    if (!KEY_LINE.test(body)) continue;
    let end = m.index + m[0].length + body.length;
    PEM_END.lastIndex = end;
    const tail = PEM_END.exec(text);
    if (tail) end += tail[0].length;
    spans.push({ start: m.index, end, type: 'private-key' });
    after = end;
  }
}

/** Built-in detector. Returns [{ start, end, type }] over the text. */
export function builtinSpans(text) {
  const spans = [];
  privateKeySpans(text, spans);
  for (const r of RULES) {
    for (const m of text.matchAll(r.re)) {
      const value = r.group ? m[r.group] : m[0];
      if (!value || (r.skip && r.skip(value)) || (r.check && !r.check(value, text, m.index))) continue;
      const start = m.index + (r.group ? m[0].lastIndexOf(value) : 0);
      spans.push({ start, end: start + value.length, type: r.type });
    }
  }
  return spans;
}

// ---------------------------------------------------------------- gitleaks

const GITLEAKS_DIRS = ['/opt/homebrew/bin', '/usr/local/bin', '/home/linuxbrew/.linuxbrew/bin'];
let gitleaksPath;

/** Path to the gitleaks binary, or null. Looks in PATH and the usual Homebrew folders,
 *  because hooks started from a GUI app can get a short PATH. */
export function findGitleaks(extraDirs = GITLEAKS_DIRS, envPath = process.env.PATH) {
  const cache = extraDirs === GITLEAKS_DIRS && envPath === process.env.PATH;
  if (cache && gitleaksPath !== undefined) return gitleaksPath;
  const dirs = [...(envPath || '').split(path.delimiter), ...extraDirs];
  const name = process.platform === 'win32' ? 'gitleaks.exe' : 'gitleaks';
  let found = null;
  for (const dir of dirs) {
    if (!path.isAbsolute(dir)) continue; // a relative entry such as "." would run the project's own file
    const p = path.join(dir, name);
    try { fs.accessSync(p, fs.constants.X_OK); found = p; break; } catch { /* next */ }
  }
  if (cache) gitleaksPath = found;
  return found;
}

export class ScanError extends Error {}
class TimeoutError extends ScanError {}

/** Run `gitleaks stdin` on the text. Returns its findings, or throws ScanError with a
 *  message that never includes scanned content. */
export function runGitleaks(text, { bin = findGitleaks(), timeoutMs = 3000, decode = true } = {}) {
  const proc = spawnSync(bin, [
    'stdin', '--no-banner', '--log-level', 'error',
    '--report-format', 'json', '--report-path', '-', '--exit-code', '0',
    ...(decode ? [] : ['--max-decode-depth', '0']),
  ], {
    input: text,
    // A neutral folder, so a .gitleaks.toml or .gitleaksignore in the project being
    // worked on can't switch rules off. GITLEAKS_CONFIG in the environment still works.
    cwd: HERE,
    timeout: timeoutMs,
    maxBuffer: 64 * 1024 * 1024,
    encoding: 'utf8',
  });
  if (proc.error?.code === 'ETIMEDOUT') throw new TimeoutError('gitleaks timed out');
  if (proc.error) throw new ScanError(`gitleaks could not run (${proc.error.code || 'error'})`);
  if (proc.status !== 0) throw new ScanError(`gitleaks exited with status ${proc.status ?? proc.signal}`);
  let report;
  try { report = JSON.parse(proc.stdout || '[]'); } catch { throw new ScanError('gitleaks gave no JSON report'); }
  if (!Array.isArray(report)) throw new ScanError('gitleaks gave an unexpected report');
  return report.map((f) => ({
    type: String(f.RuleID || 'secret').toLowerCase().replace(/[^a-z0-9-]/g, '-').slice(0, 60),
    secret: typeof f.Secret === 'string' ? f.Secret : '',
    startLine: f.StartLine, endLine: f.EndLine,
  }));
}

// ---------------------------------------------------------------- redaction

const MIN_SECRET = 6;          // shorter gitleaks values would blank out ordinary words
const B64_TOKEN = /[A-Za-z0-9+/=_-]{16,}/g;

function allIndexes(haystack, needle) {
  const out = [];
  for (let i = haystack.indexOf(needle); i !== -1; i = haystack.indexOf(needle, i + needle.length)) out.push(i);
  return out;
}

/** Spans for gitleaks findings, mapped back onto the original strings. Returns a
 *  warning when gitleaks had to fall back to scanning without decoding. */
function gitleaksSpans(strings, spansPer, opts) {
  const joined = strings.join('\n');
  let findings, warning = null;
  try {
    findings = runGitleaks(joined, opts);
  } catch (e) {
    // Decoding nested base64 can get slow on hostile input. Scan again without it, so a
    // slow page can't switch gitleaks off altogether.
    if (!(e instanceof TimeoutError)) throw e;
    findings = runGitleaks(joined, { ...opts, decode: false });
    warning = 'gitleaks timed out decoding this output, so it was scanned without decoding';
  }
  if (!findings.length) return warning;
  // First and last line (1-based) of each string within the joined text.
  const firstLine = [];
  let line = 1;
  for (const s of strings) { firstLine.push(line); line += (s.match(/\n/g) || []).length + 1; }
  for (const f of findings) {
    if (f.secret && f.secret.length < MIN_SECRET) continue;
    let located = false;
    if (f.secret) {
      strings.forEach((s, i) => {
        for (const at of allIndexes(s, f.secret)) {
          spansPer[i].push({ start: at, end: at + f.secret.length, type: f.type, gitleaks: true });
          located = true;
        }
      });
    }
    if (located || !Number.isInteger(f.startLine)) continue;
    // The value isn't in the text as written: gitleaks found it after decoding (base64,
    // hex, percent-encoding), or it spans several strings. Redact the long encoded
    // tokens on those lines, or the whole line if there are none, in every string the
    // finding's lines touch.
    const lastLine = Number.isInteger(f.endLine) ? f.endLine : f.startLine;
    strings.forEach((s, i) => {
      const lines = s.split('\n');
      if (firstLine[i] > lastLine || firstLine[i] + lines.length - 1 < f.startLine) return;
      let offset = 0;
      for (let ln = 0; ln < lines.length; ln++) {
        const abs = firstLine[i] + ln;
        if (abs >= f.startLine && abs <= lastLine) {
          const before = spansPer[i].length;
          for (const m of lines[ln].matchAll(B64_TOKEN)) {
            spansPer[i].push({ start: offset + m.index, end: offset + m.index + m[0].length, type: f.type, gitleaks: true });
          }
          if (spansPer[i].length === before && lines[ln].length) {
            spansPer[i].push({ start: offset, end: offset + lines[ln].length, type: f.type, gitleaks: true });
          }
        }
        offset += lines[ln].length + 1;
      }
    });
  }
  return warning;
}

function applySpans(text, spans, counts) {
  if (!spans.length) return text;
  // Merge overlapping spans; the merged span keeps the type of the earliest, longest one.
  spans.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
  const merged = [];
  for (const s of spans) {
    const last = merged[merged.length - 1];
    if (last && s.start < last.end) last.end = Math.max(last.end, s.end);
    else merged.push({ ...s });
  }
  let out = '', pos = 0;
  for (const s of merged) {
    out += text.slice(pos, s.start) + placeholder(s.type);
    counts[s.type] = (counts[s.type] || 0) + 1;
    pos = s.end;
  }
  return out + text.slice(pos);
}

/** Built-in spans over the strings joined by newlines, clipped back onto each string,
 *  so a key split across several strings (one per line, say) is still caught. */
function builtinSpansPer(strings) {
  const spansPer = strings.map(() => []);
  const starts = [];
  let at = 0;
  for (const s of strings) { starts.push(at); at += s.length + 1; }
  for (const span of builtinSpans(strings.join('\n'))) {
    for (let i = 0; i < strings.length; i++) {
      const lo = Math.max(span.start, starts[i]), hi = Math.min(span.end, starts[i] + strings[i].length);
      if (lo < hi) spansPer[i].push({ start: lo - starts[i], end: hi - starts[i], type: span.type });
    }
  }
  return spansPer;
}

/**
 * Redact secrets in a list of strings.
 * Returns { strings, counts: { type: n }, countsPer: [{ type: n }, …], warning }.
 * warning is set when gitleaks was wanted but failed or was cut short (the built-in
 * patterns always run).
 */
export function redactStrings(strings, { gitleaks = findGitleaks(), timeoutMs } = {}) {
  const spansPer = builtinSpansPer(strings);
  let warning = null;
  if (gitleaks && strings.some((s) => s.length)) {
    try { warning = gitleaksSpans(strings, spansPer, { bin: gitleaks, timeoutMs }); } catch (e) {
      if (!(e instanceof ScanError)) throw e;
      warning = `${e.message}; scanned with built-in patterns only`;
    }
  }
  // Drop findings that lie wholly inside an allowed range (see allowedSpans). A finding
  // that reaches past one is kept whole.
  strings.forEach((s, i) => {
    const allowed = allowedSpans(s);
    if (!allowed.length) return;
    spansPer[i] = spansPer[i].filter((sp) => !allowed.some((a) =>
      sp.start >= a.start && sp.end <= a.end && (a.kind === 'key-id' || sp.gitleaks)));
  });
  const counts = {};
  const countsPer = strings.map(() => ({}));
  const out = strings.map((s, i) => applySpans(s, spansPer[i], countsPer[i]));
  for (const c of countsPer) for (const [t, n] of Object.entries(c)) counts[t] = (counts[t] || 0) + n;
  return { strings: out, counts, countsPer, warning };
}

/** Convenience for one string. */
export function redact(text, opts) {
  const r = redactStrings([text], opts);
  return { text: r.strings[0], counts: r.counts, warning: r.warning };
}

export function describeCounts(counts) {
  return Object.entries(counts).map(([t, n]) => (n > 1 ? `${t} ×${n}` : t)).join(', ');
}
