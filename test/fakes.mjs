// Fake secrets and decoys, generated at test time.
//
// Every value is random. Token prefixes are split across string pieces so this file
// never matches a secret scanner (GitHub push protection, gitleaks) by itself.

import crypto from 'node:crypto';

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const UPPER32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const HEX = '0123456789abcdef';
const B64 = ALNUM + '+/';

export function rand(alphabet, n) {
  const bytes = crypto.randomBytes(n);
  let s = '';
  for (let i = 0; i < n; i++) s += alphabet[bytes[i] % alphabet.length];
  return s;
}
const digits = (n) => rand('0123456789', n);
const j = (...parts) => parts.join('');

function luhnComplete(body) {
  let sum = 0;
  for (let i = 0; i < body.length; i++) {
    let d = +body[body.length - 1 - i];
    if (i % 2 === 0) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  }
  return body + ((10 - (sum % 10)) % 10);
}
export const card = (prefix, len) => luhnComplete(prefix + digits(len - prefix.length - 1));
const group4 = (s) => s.match(/.{1,4}/g).join(' ');

function pemBody(lines = 6) {
  return Array.from({ length: lines }, () => rand(B64, 64)).join('\n');
}
const pem = (label, body = pemBody()) =>
  j('-----BEGIN ', label, ' PRIVATE', ' KEY-----\n', body, '\n-----END ', label, ' PRIVATE', ' KEY-----');

function ssn() {
  const area = String(100 + Math.floor(Math.random() * 565)).padStart(3, '0');
  return `${area === '666' ? '667' : area}-${String(10 + Math.floor(Math.random() * 89))}-${String(1000 + Math.floor(Math.random() * 8999))}`;
}

/**
 * Each fake: { name, value, context(value) }. `value` is the exact secret; `context` is
 * how it shows up in real tool output. `builtin` says whether the built-in patterns are
 * meant to catch it (the rest rely on gitleaks).
 */
export function fakeSecrets() {
  return [
    { name: 'aws-access-key', builtin: true, value: j('AK', 'IA', rand(UPPER32, 16)), ctx: (v) => `aws_access_key_id = ${v}` },
    { name: 'aws-secret-key', builtin: true, value: rand(ALNUM + '+/', 40), ctx: (v) => `aws_secret_access_key = ${v}` },
    { name: 'github-pat', builtin: true, value: j('gh', 'p_', rand(ALNUM, 36)), ctx: (v) => `GITHUB_TOKEN=${v}` },
    { name: 'github-fine-grained', builtin: true, value: j('github', '_pat_', rand(ALNUM, 22), '_', rand(ALNUM, 59)), ctx: (v) => `token: ${v}` },
    { name: 'anthropic-api-key', builtin: true, value: j('sk-', 'ant-', 'api03-', rand(ALNUM + '_-', 93), 'AA'), ctx: (v) => `ANTHROPIC_API_KEY="${v}"` },
    { name: 'openai-project-key', builtin: true, value: j('sk-', 'proj-', rand(ALNUM + '_-', 74), 'T3Blbk', 'FJ', rand(ALNUM + '_-', 74)), ctx: (v) => `OPENAI_API_KEY=${v}` },
    { name: 'stripe-live-key', builtin: true, value: j('sk', '_live_', rand(ALNUM, 99)), ctx: (v) => `stripe.api_key = "${v}"` },
    { name: 'slack-bot-token', builtin: true, value: j('xo', 'xb-', digits(12), '-', digits(13), '-', rand(ALNUM, 24)), ctx: (v) => `SLACK_BOT_TOKEN=${v}` },
    { name: 'slack-webhook', builtin: true, value: j('https://hooks.', 'slack.com/services/T', rand(UPPER32, 10), '/B', rand(UPPER32, 10), '/', rand(ALNUM, 24)), ctx: (v) => `webhook: ${v}` },
    { name: 'google-api-key', builtin: true, value: j('AI', 'za', 'Sy', rand(ALNUM + '_-', 33)), ctx: (v) => `const key = '${v}';` },
    { name: 'url-password', builtin: true, value: rand(ALNUM, 18), ctx: (v) => `DATABASE_URL=postgres://app:${v}@db.internal:5432/app` },
    { name: 'gitlab-pat', builtin: false, value: j('gl', 'pat-', rand(ALNUM, 20)), ctx: (v) => `GITLAB_TOKEN=${v}` },
    { name: 'npm-token', builtin: false, value: j('np', 'm_', rand(ALNUM, 36)), ctx: (v) => `//registry.npmjs.org/:_authToken=${v}` },
    { name: 'sendgrid-key', builtin: false, value: j('SG', '.', rand(ALNUM, 22), '.', rand(ALNUM, 43)), ctx: (v) => `SENDGRID_API_KEY=${v}` },
    { name: 'huggingface-token', builtin: false, value: j('h', 'f_', rand('abcdefghijklmnopqrstuvwxyz', 34)), ctx: (v) => `HF_TOKEN=${v}` },
    { name: 'digitalocean-token', builtin: false, value: j('dop', '_v1_', rand(HEX, 64)), ctx: (v) => `DO_TOKEN=${v}` },
    { name: 'shopify-token', builtin: false, value: j('shp', 'at_', rand(HEX, 32)), ctx: (v) => `SHOPIFY_ACCESS_TOKEN=${v}` },
    { name: 'pypi-token', builtin: false, value: j('pypi', '-AgEIcHlwaS5vcmc', rand(ALNUM + '_-', 70)), ctx: (v) => `password = ${v}` },
    { name: 'jwt', builtin: false, value: j('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9', '.', 'eyJzdWIiOiI', rand(ALNUM, 40), '.', rand(ALNUM + '_-', 43)), ctx: (v) => `Authorization: Bearer ${v}` },
    { name: 'generic-env-secret', builtin: false, value: rand(ALNUM, 40), ctx: (v) => `MAILGUN_API_SECRET=${v}` },
    { name: 'rsa-private-key', builtin: true, value: pem('RSA'), ctx: (v) => `${v}\n` },
    { name: 'openssh-private-key', builtin: true, value: pem('OPENSSH', 'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB' + rand(B64, 12) + '\n' + pemBody(5)), ctx: (v) => v },
    {
      // A service-account JSON keeps the key on one line with literal \n escapes.
      name: 'private-key-in-json', builtin: true,
      value: pem('', pemBody(8)).replace('BEGIN  ', 'BEGIN ').replace('END  ', 'END ').replace(/\n/g, '\\n'),
      ctx: (v) => `{\n  "type": "service_account",\n  "private_key": "${v}\\n",\n  "client_email": "svc@example.iam.gserviceaccount.com"\n}`,
    },
    { name: 'ssn', builtin: true, value: ssn(), ctx: (v) => `Applicant SSN: ${v}` },
    { name: 'visa-card', builtin: true, value: group4(card('4', 16)), ctx: (v) => `card on file: ${v} exp 08/29` },
    { name: 'mastercard', builtin: true, value: card('5' + (1 + Math.floor(Math.random() * 5)), 16), ctx: (v) => `"pan": "${v}"` },
    { name: 'amex-card', builtin: true, value: card('37', 15), ctx: (v) => `amex ${v}` },
    { name: 'stripe-webhook-secret', builtin: true, value: j('wh', 'sec_', rand(ALNUM, 32)), ctx: (v) => `57:# STRIPE_WEBHOOK_SECRET = "${v}"` },
    {
      name: 'betterstack-heartbeat', builtin: true, value: rand(ALNUM, 24),
      ctx: (v) => `{"id":"123456","attributes":{"url":"https:\\/\\/uptime.better${'stack'}.com\\/api\\/v1\\/heartbeat\\/${v}","name":"nightly-cron"}}`,
    },
    { name: 'betterstack-heartbeat-md', builtin: true, value: rand(ALNUM, 24), ctx: (v) => `- **Ping URL**: https://uptime.better${'stack'}.com/api/v1/heartbeat/${v}\n` },
    { name: 'totp-otpauth-uri', builtin: true, value: rand(UPPER32, 32), ctx: (v) => j('otp', 'auth://totp/Example:dev%40example.com?issuer=Example&secret=', v, '&digits=6') },
    {
      // WordPress Two-Factor plugin usermeta, as `wp db query` prints it.
      name: 'totp-usermeta', builtin: true, value: rand(UPPER32, 32),
      ctx: (v) => `user_id\tmeta_key\tmeta_value\n5\t_two_factor_enabled_providers\ta:1:{i:0;s:15:"Two_Factor_Totp";}\n5\t_two_factor_totp_key\t${v}`,
    },
    { name: 'totp-padded-table', builtin: true, value: rand(UPPER32, 16), ctx: (v) => `| _two_factor_enabled_providers | a:1:{i:0;s:15:"Two_Factor_Totp";} |\n| _two_factor_totp_key          | ${v} |` },
    { name: 'totp-vertical', builtin: true, value: rand(UPPER32, 32), ctx: (v) => `*************************** 1. row ***************************\n  meta_key: _two_factor_totp_key\nmeta_value: ${v}` },
    { name: 'totp-otpauth-html', builtin: true, value: rand(UPPER32, 32), ctx: (v) => j('<a href="otp', 'auth://totp/ACME Co:dev@example.com?issuer=ACME&amp;secret=', v, '">') },
    { name: 'totp-otpauth-json', builtin: true, value: rand(UPPER32, 32), ctx: (v) => j('{"uri":"otp', 'auth://totp/Ex:me?issuer=Ex\\u0026secret=', v, '"}') },
    { name: 'betterstack-heartbeat-encoded', builtin: true, value: rand(ALNUM, 24), ctx: (v) => `url=https%3A%2F%2Fuptime.better${'stack'}.com%2Fapi%2Fv1%2Fheartbeat%2F${v}&schedule=hourly` },
    { name: 'secret-header-json', builtin: true, value: rand(HEX, 30) + 'a1', ctx: (v) => `headers: { 'Content-Type': 'application/json', 'X-Api-Key': '${v}' }` },
    { name: 'secret-header-long', builtin: true, value: 'IQoJ' + rand(B64, 900) + '9', ctx: (v) => `> X-Amz-Security-Token: ${v}\n> Host: example.com` },
    { name: 'secret-header', builtin: true, value: rand(HEX, 38) + 'a1', ctx: (v) => `curl -X GET 'https://example.org/wp-json/site/v1/health' -H 'X-Health-Key: ${v}'` },
  ];
}

/** Text that must come through unchanged. */
export function decoys() {
  const uuid = crypto.randomUUID();
  return [
    `commit ${rand(HEX, 40)}\nAuthor: Example Dev <dev@example.com>\nDate:   Sun Nov 29 10:00:00 2026`,
    `request id ${uuid}, trace ${rand(HEX, 32)}`,
    `"integrity": "sha512-${rand(B64, 86)}=="`,
    `sha256:${rand(HEX, 64)}  dist/app.js`,
    `{"created_at": ${Date.now()}, "id": ${digits(18)}, "order": "ORD-${digits(8)}"}`,
    'Use the Stripe test card 4242 4242 4242 4242 or 4000 0566 5566 5556.',
    `Example key from the AWS docs: AK${'IA'}IOSFODNN7EXAMPLE`,
    'export OPENAI_API_KEY=YOUR_API_KEY_HERE\nexport TOKEN=${TOKEN}\npassword: <your-password>',
    "if (line.startsWith('-----BEGIN RSA PRIVATE KEY-----')) parsePem(line);",
    'Call me at 212-555-0143 or (312) 555-0199. Meeting on 2026-11-29 at 10:30.',
    'Server 192.168.1.20 listens on 0.0.0.0:8080; ULID 01JDQ3Z8X5K2V7N9P4R6T8W0Y2.',
    `background-image: url(data:image/png;base64,${rand(B64, 120)}=);`,
    'version 4.18.2, node v24.22.3, build 20261129.3, port 54321',
    'postgres://user:password@localhost:5432/db and https://${USER}:${PASS}@example.com',
    `color: #${rand(HEX, 6)}; --hash: ${rand(HEX, 8)};`,
    `curl -X PUT "${presignedUrl()}" --data-binary @image.png`,
    `X-Request-Id: ${uuid}\nX-Api-Key: YOUR_API_KEY_HERE\ncurl -H "X-Api-Key: $API_KEY" -H 'X-Cache-Key: none'`,
    "const totpKey = generateTotpSecretKey();\nconst mfaSecret = base32Encode(bytes);\n\"two_factor_totp_key\": null, totpSecretLength: 32",
    'user_id\tmeta_key\tLENGTH(meta_value)\n5\t_two_factor_totp_key\t32\n5\t_two_factor_backup_codes\t412',
    "headers: { 'X-Api-Key': process.env.API_KEY_2, 'X-Auth-Token': getToken2FromStore() }",
    'totp_key:\n  description: SOMETHINGLONGUPPERCASE\nmfa_secret: base32encodedvalue',
    `STRIPE_WEBHOOK_SECRET = whsec_...\nhttps://uptime.better${'stack'}.com/team/t123456/heartbeats/${digits(6)}`,
  ];
}

/**
 * A SigV4 presigned S3 URL as a presigner prints it: the access key id sits in
 * X-Amz-Credential next to a session token and signature. The key id is an identifier,
 * not a secret, and the URL only works byte for byte, so it must come through unchanged.
 * `sep` is how the credential scope's slashes are written: '%2F' (encoded) or '/'.
 */
export function presignedUrl({ keyId = j('AS', 'IA', rand(UPPER32, 16)), sep = '%2F', tokenChars = 1000 } = {}) {
  const enc = (s) => s.replace(/\+/g, '%2B').replace(/\//g, '%2F').replace(/=/g, '%3D');
  // Real STS session tokens start with this base64 ("!\n\torigin_ec…").
  const token = enc('IQoJb3JpZ2luX2Vj' + rand(B64, tokenChars) + '==');
  const scope = [keyId, '20261203', 'us-east-1', 's3', 'aws4_request'].join(sep);
  return `https://example-bucket.s3.us-east-1.amazonaws.com/datasets/${crypto.randomUUID()}.png` +
    `?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Content-Sha256=UNSIGNED-PAYLOAD&X-Amz-Credential=${scope}` +
    `&X-Amz-Date=20261203T010203Z&X-Amz-Expires=86400&X-Amz-Security-Token=${token}` +
    `&X-Amz-Signature=${rand(HEX, 64)}&X-Amz-SignedHeaders=host&x-id=PutObject`;
}
