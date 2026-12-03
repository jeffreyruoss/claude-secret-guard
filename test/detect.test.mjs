import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { builtinSpans, countPlaceholders, findGitleaks, luhn, placeholder, redact, redactStrings } from '../src/detect.mjs';
import { card, decoys, fakeSecrets, presignedUrl, rand } from './fakes.mjs';

const GITLEAKS = findGitleaks();
const BUILTIN = { gitleaks: null };
const noGitleaks = GITLEAKS ? false : 'gitleaks is not installed';

/** True if any 20-character piece of the value survived (catches partial key leaks). */
function leaked(out, value) {
  const flat = (s) => s.replace(/-----[A-Z ]+-----/g, '').replace(/\\n|\s/g, '');
  const core = flat(value), text = flat(out);
  if (core.length < 20) return text.includes(core);
  for (let i = 0; i + 20 <= core.length; i += 10) if (text.includes(core.slice(i, i + 20))) return true;
  return false;
}

test('built-in patterns redact every secret type they cover', () => {
  for (let round = 0; round < 25; round++) {
    for (const f of fakeSecrets().filter((x) => x.builtin)) {
      const { text, counts } = redact(f.ctx(f.value), BUILTIN);
      assert.ok(!leaked(text, f.value), `${f.name} leaked`);
      assert.ok(countPlaceholders(text) >= 1, `${f.name}: no placeholder`);
      assert.ok(Object.keys(counts).length >= 1);
    }
  }
});

test('with gitleaks, every fake secret is redacted', { skip: noGitleaks }, () => {
  for (let round = 0; round < 5; round++) {
    // gitleaks' generic rule misses about 1% of random values, so that type is measured
    // by bench/coverage.mjs instead of asserted here.
    for (const f of fakeSecrets().filter((x) => x.name !== 'generic-env-secret')) {
      const { text, warning } = redact(f.ctx(f.value));
      assert.equal(warning, null);
      assert.ok(!leaked(text, f.value), `${f.name} leaked`);
    }
  }
});

test('decoys come through unchanged', () => {
  for (let round = 0; round < 50; round++) {
    for (const d of decoys()) assert.equal(redact(d, BUILTIN).text, d);
  }
});

test('decoys come through unchanged with gitleaks', { skip: noGitleaks }, () => {
  for (let round = 0; round < 3; round++) {
    for (const d of decoys()) assert.equal(redact(d).text, d);
  }
});

test('a secret found only after base64 decoding is still redacted', { skip: noGitleaks }, () => {
  const token = 'gh' + 'p_' + rand('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789', 36);
  const encoded = Buffer.from(`GITHUB_TOKEN=${token}`).toString('base64');
  const text = `apiVersion: v1\nkind: Secret\ndata:\n  token: ${encoded}\n`;
  const out = redact(text).text;
  assert.ok(!out.includes(encoded));
  assert.ok(out.includes('kind: Secret'));
});

test('every copy of a secret is replaced, across strings', { skip: noGitleaks }, () => {
  const npm = 'np' + 'm_' + rand('abcdefghijklmnopqrstuvwxyz0123456789', 36);
  const r = redactStrings([`NPM_TOKEN=${npm}`, `echo ${npm}`, 'clean']);
  assert.ok(r.strings.every((s) => !s.includes(npm)));
  assert.equal(r.strings[2], 'clean');
});

test('the placeholder itself is never detected again', () => {
  const once = redact(fakeSecrets()[2].ctx(fakeSecrets()[2].value)).text;
  assert.equal(redact(once).text, once);
});

test('a truncated private key (no END line) is still redacted', () => {
  const f = fakeSecrets().find((x) => x.name === 'rsa-private-key');
  const cut = f.value.slice(0, Math.floor(f.value.length / 2));
  const { text } = redact(`$ cat key.pem\n${cut}`, BUILTIN);
  assert.ok(!leaked(text, cut.split('\n').slice(1).join('\n')));
  assert.ok(text.startsWith('$ cat key.pem\n'));
});

test('code that only mentions the PEM header is left alone', () => {
  const code = "const H = '-----BEGIN " + "PRIVATE KEY-----';\nif (s.startsWith(H)) return parse(s);\n";
  assert.deepEqual(builtinSpans(code), []);
});

test('overlapping findings become one placeholder', () => {
  const f = fakeSecrets().find((x) => x.name === 'github-pat');
  const text = `x ${f.value} y`;
  const r = redactStrings([text], BUILTIN);
  assert.equal(countPlaceholders(r.strings[0]), 1);
  assert.equal(r.strings[0], `x ${placeholder('github-token')} y`);
});

test('two private keys back to back are both redacted', () => {
  const a = fakeSecrets().find((x) => x.name === 'rsa-private-key').value;
  const b = fakeSecrets().find((x) => x.name === 'rsa-private-key').value;
  const { text, counts } = redact(`${a}\n${b}\n`, BUILTIN);
  assert.equal(counts['private-key'], 2);
  assert.ok(!leaked(text, a) && !leaked(text, b));
});

test('prose that mentions a PEM header keeps the rest of the document', () => {
  const doc = 'A PEM file starts with -----BEGIN ' + 'PRIVATE KEY----- and then has base64 lines.\nStore these files outside the repo.\nNext section: rotation.\n';
  assert.equal(redact(doc, BUILTIN).text, doc);
});

test('a key split across several strings is still redacted', () => {
  const key = fakeSecrets().find((x) => x.name === 'rsa-private-key').value;
  const r = redactStrings(key.split('\n'), BUILTIN);
  assert.ok(!leaked(r.strings.join('\n'), key));
});

test('AWS CLI JSON credentials are redacted', () => {
  const secret = rand('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', 40);
  const json = `{"Credentials": {"AccessKeyId": "AS${'IA'}${rand('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 16)}", "SecretAccessKey": "${secret}"}}`;
  const out = redact(json, BUILTIN).text;
  assert.ok(!out.includes(secret));
  assert.equal(countPlaceholders(out), 2);
});

test('a presigned S3 URL comes through byte for byte', () => {
  for (let i = 0; i < 25; i++) {
    // As the Runway MCP's init_upload returns it: the URL twice, once inside a curl command.
    for (const url of [presignedUrl(), presignedUrl({ sep: '/' })]) {
      const json = JSON.stringify({ uploadUrls: [url], instructions: `curl -X PUT "${url}" --data-binary @image.png` });
      assert.equal(redact(json, BUILTIN).text, json);
    }
    // JSON that escapes slashes (PHP's json_encode).
    const escaped = `{"url":"${presignedUrl({ sep: '/' }).replace(/\//g, '\\/')}"}`;
    assert.equal(redact(escaped, BUILTIN).text, escaped);
  }
});

test('a presigned S3 URL comes through byte for byte with gitleaks', { skip: noGitleaks }, () => {
  // Many random URLs in one output, so a rule that misfires on some signatures or session
  // tokens shows up. Past ~80 KB gitleaks starts flagging percent-decoded session tokens,
  // which is why one run here is ~300 KB.
  for (const n of [30, 200]) {
    const urls = Array.from({ length: n }, (_, i) => presignedUrl({ sep: i % 2 ? '/' : '%2F' }));
    const r = redactStrings(urls);
    assert.deepEqual(r.strings, urls, `${n} URLs`);
    assert.equal(r.warning, null);
    const joined = urls.join('\n');
    assert.equal(redact(joined).text, joined, `${n} URLs in one string`);
  }
});

test('a secret written into a presigned URL is still redacted', () => {
  const f = fakeSecrets().find((x) => x.name === 'github-pat');
  const url = `${presignedUrl()}&token=${f.value}`;
  for (const opts of [BUILTIN, ...(GITLEAKS ? [{}] : [])]) {
    assert.equal(redact(url, opts).text, url.replace(f.value, placeholder('github-token')));
  }
});

test('AWS key ids outside a presigned URL scope are still redacted', () => {
  const keyId = 'AS' + 'IA' + rand('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 16);
  const secret = rand('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', 40);
  const url = presignedUrl({ keyId });
  // The same key id next to its secret, in the same output as a URL that uses it.
  const creds = `[default]\naws_access_key_id = ${keyId}\naws_secret_access_key = ${secret}\n`;
  for (const opts of [BUILTIN, ...(GITLEAKS ? [{}] : [])]) {
    const out = redact(`${creds}${url}\n`, opts).text;
    assert.equal(out, `[default]\naws_access_key_id = ${placeholder('aws-access-key')}\naws_secret_access_key = ${placeholder('aws-secret-key')}\n${url}\n`);
    // Only a full credential scope (date, region, service, aws4_request) makes it a presigned URL.
    for (const near of [`X-Amz-Credential=${keyId}`, `X-Amz-Credential=${keyId}%2F20261203%2Fus-east-1`, `Credential=${keyId}/20261203/us-east-1/s3/aws4_request`]) {
      assert.ok(!redact(near, opts).text.includes(keyId), near.replace(keyId, '<key id>'));
    }
  }
});

test('a URL password with an unencoded @ is redacted in full', () => {
  const out = redact('DATABASE_URL=postgres://admin:Pa55w0rd@ss@db.example.com:5432/app', BUILTIN).text;
  assert.equal(out, `DATABASE_URL=postgres://admin:${placeholder('url-password')}@db.example.com:5432/app`);
  assert.deepEqual(builtinSpans('GET https://discord.com/api/users/@me'), []);
});

test('when gitleaks decoding times out, it scans again without decoding', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'csg-'));
  const bin = path.join(dir, 'gitleaks');
  // Hangs unless asked not to decode, then reports one finding.
  fs.writeFileSync(bin, `#!/bin/sh\ncase "$*" in *max-decode-depth*) cat >/dev/null; echo '[{"RuleID":"npm-access-token","Secret":"npm_tokenvalue123","StartLine":1,"EndLine":1}]';; *) sleep 5;; esac\n`, { mode: 0o755 });
  const r = redact('NPM=npm_tokenvalue123', { gitleaks: bin, timeoutMs: 300 });
  assert.equal(r.text, `NPM=${placeholder('npm-access-token')}`);
  assert.match(r.warning, /scanned without decoding/);
  fs.rmSync(dir, { recursive: true });
});

test('a short gitleaks value is ignored instead of blanking its line', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'csg-'));
  const bin = path.join(dir, 'gitleaks');
  fs.writeFileSync(bin, `#!/bin/sh\ncat >/dev/null; echo '[{"RuleID":"generic-api-key","Secret":"abcd","StartLine":1,"EndLine":1}]'\n`, { mode: 0o755 });
  const line = 'const embedding_key = "abcd"; // a long line of ordinary code here';
  assert.equal(redact(line, { gitleaks: bin }).text, line);
  fs.rmSync(dir, { recursive: true });
});

test('luhn', () => {
  assert.equal(luhn('79927398713'), true);
  assert.equal(luhn('79927398710'), false);
});

test('known test cards and look-alike numbers are not redacted', () => {
  for (const s of ['4242 4242 4242 4242', '5555-5555-5555-4444', '378282246310005', '1764432000123', '0000000000000000']) {
    assert.deepEqual(builtinSpans(`n=${s}`), [], s);
  }
});

test('bare card-length numbers need a card word nearby; decimals never match', () => {
  for (let i = 0; i < 50; i++) {
    const n = card('4', 16);
    assert.deepEqual(builtinSpans(`"seed": ${n},`), [], 'bare number with no card word');
    assert.deepEqual(builtinSpans(`weight -0.${n}`), [], 'decimal fraction');
    assert.equal(builtinSpans(`card_number=${n}`).length, 1, 'labelled number');
  }
});

test('URL passwords that are placeholders or too short are left alone', () => {
  for (const u of ['https://user:pass@host', 'https://a:b@host', 'redis://:${REDIS_PASSWORD}@cache', 'https://u:changeme@x']) {
    assert.deepEqual(builtinSpans(u), [], u);
  }
  assert.equal(builtinSpans('mysql://root:Tr0ub4dor3x@db:3306/app').length, 1);
});

test('when gitleaks fails, built-in patterns still run and a warning says so', () => {
  const f = fakeSecrets().find((x) => x.name === 'github-pat');
  const r = redact(f.ctx(f.value), { gitleaks: '/usr/bin/false' });
  // `false` exits without reading stdin, so the write can lose the race and fail with EPIPE.
  assert.match(r.warning, /gitleaks (exited with status 1|could not run \(EPIPE\)); scanned with built-in patterns only/);
  assert.ok(!r.text.includes(f.value));
});

test('a gitleaks that hangs is cut off at the timeout', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'csg-'));
  const slow = path.join(dir, 'gitleaks');
  fs.writeFileSync(slow, '#!/bin/sh\nsleep 5\n', { mode: 0o755 });
  const t = Date.now();
  const r = redact('hello', { gitleaks: slow, timeoutMs: 300 });
  assert.ok(Date.now() - t < 2000);
  assert.match(r.warning, /gitleaks timed out/);
  fs.rmSync(dir, { recursive: true });
});

test('gitleaks warnings never contain the scanned text', () => {
  const f = fakeSecrets().find((x) => x.name === 'npm-token');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'csg-'));
  const echo = path.join(dir, 'gitleaks');
  fs.writeFileSync(echo, '#!/bin/sh\ncat\n', { mode: 0o755 }); // echoes input: not JSON
  const r = redact(f.ctx(f.value), { gitleaks: echo });
  assert.match(r.warning, /no JSON report/);
  assert.ok(!r.warning.includes(f.value));
  fs.rmSync(dir, { recursive: true });
});

test('findGitleaks returns null when it is nowhere on the path, and ignores relative entries', () => {
  assert.equal(findGitleaks([], ''), null);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'csg-'));
  fs.writeFileSync(path.join(dir, 'gitleaks'), '#!/bin/sh\n', { mode: 0o755 });
  const cwd = process.cwd();
  process.chdir(dir);
  try { assert.equal(findGitleaks([], '.'), null); } finally { process.chdir(cwd); }
  fs.rmSync(dir, { recursive: true });
});
