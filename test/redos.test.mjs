// Every built-in pattern must stay linear on hostile input. Each case is 200 KB built to
// make a backtracking regex engine try hard: long runs that almost match.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { allowedSpans, builtinSpans } from '../src/detect.mjs';

const N = 200_000;
const fill = (unit) => unit.repeat(Math.ceil(N / unit.length)).slice(0, N);

const CASES = {
  'letters': fill('a'),
  'digits': fill('1'),
  'digits and spaces': fill('1 '),
  'digits and dashes': fill('4-'),
  'dashes': fill('-'),
  'aws prefix runs': fill('AKIA'),
  'github prefix runs': fill('ghp_'),
  'anthropic prefix': 'sk-ant-api03-' + fill('a'),
  'openai prefix': 'sk-proj-' + fill('a'),
  'openai legacy near miss': fill('sk-' + 'a'.repeat(20) + 'T3BlbkFJ'),
  'stripe near miss': fill('sk_live_'),
  'stripe webhook runs': fill('whsec_'),
  'heartbeat path': 'uptime.betterstack.com/api/v1/heartbeat/' + fill('a'),
  'heartbeat prefix runs': fill('betteruptime.com/api/v1/heartbeat/'),
  'otpauth runs': fill('otpauth://totp/a?'),
  'otpauth params': 'otpauth://totp/a?' + fill('b&'),
  'totp key runs': fill('totp_key: '),
  'totp name near miss': fill('two_factor_' + 'a'.repeat(29)),
  'totp value near miss': fill('two_factor_totp_key\tA'),
  'header runs': fill('X-a-Key: '),
  'header value near miss': 'X-Key: ' + fill('a'),
  'header long value near miss': 'X-Key: ' + fill('a1'),
  'header quoted runs': fill('"X-Key": "'),
  'otpauth amp params': 'otpauth://totp/a?' + fill('b&amp;'),
  'otpauth label runs': fill('otpauth://totp/a b '),
  'totp padded near miss': fill('totp_key' + ' '.repeat(64)),
  'totp vertical runs': fill('totp_key\nmeta_value: '),
  'heartbeat encoded runs': fill('betterstack.com%2Fapi%2Fv1%2Fheartbeat%2F'),
  'slack runs': fill('xoxb-'),
  'slack webhook path': 'https://hooks.slack.com/services/' + fill('/'),
  'url with no @': 'postgres://' + fill('u:'),
  'url colons': fill('a://b:'),
  'pem headers with no body': fill('-----BEGIN RSA PRIVATE KEY-----'),
  'pem body with no end': '-----BEGIN PRIVATE KEY-----\n' + fill('QUJD\n'),
  'pem near-miss header': fill('-----BEGIN ' + 'A '.repeat(30)),
  'ssn-ish': fill('123-45-'),
  'google prefix': fill('AIza'),
  'presigned credential, no scope': fill('X-Amz-Credential=' + 'A'.repeat(130)),
  'presigned credential, partial scope': fill('X-Amz-Credential=' + 'A'.repeat(20) + '%2F20261203%2F' + 'a'.repeat(31)),
  'presigned scope then URL runs': 'X-Amz-Credential=' + 'A'.repeat(20) + '/20261203/us-east-1/s3/aws4_request ' + fill('https://a\\/'),
};

for (const [name, text] of Object.entries(CASES)) {
  test(`linear time: ${name}`, () => {
    const t = performance.now();
    builtinSpans(text);
    allowedSpans(text);
    const ms = performance.now() - t;
    assert.ok(ms < 500, `${name} took ${ms.toFixed(0)} ms on ${text.length} chars`);
  });
}

// The local-model check's "password: value" pattern (src/local-model.mjs).
import { VALUE_RE } from '../src/local-model.mjs';

const VALUE_CASES = {
  'keyword and separator runs': fill('pw:'),
  'keyword then long token': 'password: ' + fill('a'),
  'keyword then filler runs': fill('password for the a '),
  'separator words': fill('password is '),
  'dash runs': fill('pin - '),
};
for (const [name, text] of Object.entries(VALUE_CASES)) {
  test(`linear time, VALUE_RE: ${name}`, () => {
    const t = performance.now();
    VALUE_RE.test(text);
    const ms = performance.now() - t;
    assert.ok(ms < 500, `${name} took ${ms.toFixed(0)} ms on ${text.length} chars`);
  });
}

// Repeated quoted lines are dropped before a held Gmail result goes to the local model.
import { dropRepeats } from '../src/local-model.mjs';

const REPEAT_CASES = {
  'quoted lines': fill('> the same quoted line that is long enough to count as a repeat\n'),
  'space runs before blank lines': ' '.repeat(100000) + '\n\n' + fill('x\n'),
  'labels': fill('plaintextBody: '),
  'blank lines': fill('\n'),
};
for (const [name, text] of Object.entries(REPEAT_CASES)) {
  test(`linear time, repeated lines: ${name}`, () => {
    const t = performance.now();
    dropRepeats(text, /^(?:plaintextBody|htmlBody|body|snippet|text|content): /);
    const ms = performance.now() - t;
    assert.ok(ms < 500, `${name} took ${ms.toFixed(0)} ms on ${text.length} chars`);
  });
}
