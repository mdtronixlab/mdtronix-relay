// Test of the alerts to the Smart Nivas app, POST /v1/push, against a local relay and a stand-in for Google.
// Run with `npm test`.

import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { generateKeyPairSync, createVerify } from 'node:crypto';
import { writeFileSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const PORT = 8802;
const GOOGLE_PORT = 8803;
const BASE = `http://127.0.0.1:${PORT}`;
const ENV_FILE = `.wrangler/test-push.vars`;
const cwd = fileURLToPath(new URL('..', import.meta.url));
const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } });

let dev;
let google;
let sent = [];
let tokensGiven = 0;
let answers = [];

before(async () => {
  google = createServer(async (req, res) => {
    let raw = '';
    for await (const part of req) raw += part;
    const reply = (status, body) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    if (req.url === '/token') {
      const [head, claims, signature] = new URLSearchParams(raw).get('assertion').split('.');
      const good = createVerify('RSA-SHA256').update(`${head}.${claims}`).verify(publicKey, Buffer.from(signature, 'base64url'));
      const { iss, scope } = JSON.parse(Buffer.from(claims, 'base64url'));
      if (!good || iss !== 'sender@example.test' || scope !== 'https://www.googleapis.com/auth/firebase.messaging') return reply(400, {});
      return reply(200, { access_token: `access-${++tokensGiven}`, expires_in: 3600 });
    }
    sent.push({ url: req.url, auth: req.headers.authorization, body: JSON.parse(raw) });
    const [status, code] = answers.shift() ?? [200];
    return status === 200 ? reply(200, { name: 'projects/p/messages/1' }) : reply(status, { error: { status: 'X', details: code ? [{ errorCode: code }] : [] } });
  }).listen(GOOGLE_PORT, '127.0.0.1');

  spawnSync('mkdir', ['-p', '.wrangler'], { cwd });
  const account = JSON.stringify({ project_id: 'test-project', client_email: 'sender@example.test', private_key: privateKey });
  writeFileSync(`${cwd}/${ENV_FILE}`, `FCM_SERVICE_ACCOUNT='${account}'\nDEV_GOOGLE_URL=http://127.0.0.1:${GOOGLE_PORT}\n`);
  dev = spawn('npx', ['wrangler', 'dev', '--port', String(PORT), '--local', '--persist-to', `.wrangler/test-state-${PORT}`, '--env-file', ENV_FILE], { cwd, shell: true, stdio: 'ignore' });
  for (let i = 0; i < 90; i++) {
    if (await fetch(`${BASE}/healthz`).then((r) => r.ok, () => false)) return;
    await new Promise((r) => setTimeout(r, 1000));
  }
  throw new Error('relay did not start');
});

after(() => {
  google?.close();
  rmSync(`${cwd}/${ENV_FILE}`, { force: true });
  if (!dev) return;
  if (process.platform === 'win32') spawnSync('taskkill', ['/pid', String(dev.pid), '/T', '/F']);
  else dev.kill();
});

beforeEach(() => { sent = []; answers = []; });

let phones = 0;
const phone = () => `phone-${++phones}:${'a'.repeat(120)}`;
const push = (body, app = 'com.mdtronix.smartnivas') =>
  fetch(`${BASE}/v1/push`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ push_token: phone(), registration_info: { app_id: app, app_version: '1', webhook_id: 'w' }, ...body }) });

test('an alert goes to the phone, as loud as it is meant', async () => {
  const token = phone();
  const res = await push({ push_token: token, title: 'Water leak', message: 'Kitchen sink is wet.', data: { channel: 'danger', tag: 'leak-1', clickAction: '/security' } });
  assert.equal(res.status, 201);
  assert.equal(sent[0].url, '/v1/projects/test-project/messages:send');
  assert.deepEqual(sent[0].body, {
    message: {
      token,
      notification: { title: 'Water leak', body: 'Kitchen sink is wet.' },
      data: { page: '/security' },
      android: { priority: 'HIGH', ttl: '86400s', notification: { channel_id: 'danger', tag: 'leak-1' } },
    },
  });
});

test('a plain message from an automation needs only a text', async () => {
  assert.equal((await push({ message: 'Dinner!' })).status, 201);
  assert.deepEqual(sent[0].body.message.notification, { body: 'Dinner!' });
  assert.equal(sent[0].body.message.android.notification.channel_id, 'alerts');
  assert.equal('data' in sent[0].body.message, false);
});

test('one access token serves many alerts, and a refused one is replaced', async () => {
  await push({ message: 'a' });
  const given = tokensGiven;
  await push({ message: 'b' });
  assert.equal(tokensGiven, given);
  answers = [[401]];
  assert.equal((await push({ message: 'c' })).status, 201);
  assert.equal(tokensGiven, given + 1);
});

test('an alert cannot open a website', async () => {
  for (const clickAction of ['https://evil.example', '//evil.example', '/\\evil.example', 'javascript:1', 'smartnivas://x']) {
    await push({ message: 'x', data: { clickAction } });
    assert.equal(sent.at(-1).body.message.data, undefined, clickAction);
  }
});

test('orders to the app are not shown as text', async () => {
  assert.equal((await push({ message: 'clear_notification', data: { tag: 'x' } })).status, 202);
  assert.equal((await push({ message: 'command_screen_on' })).status, 202);
  assert.equal(sent.length, 0);
});

test('long text in Hindi still fits what Google takes', async () => {
  await push({ message: 'पानी'.repeat(1000), title: 'क'.repeat(500) });
  assert.ok(Buffer.byteLength(JSON.stringify(sent[0].body.message.notification)) < 4000);
});

test('says why an alert did not arrive', async () => {
  answers = [[404, 'UNREGISTERED']];
  const gone = await push({ message: 'x' });
  assert.equal(gone.status, 410);
  assert.match((await gone.json()).message, /removed/);
  answers = [[429, 'QUOTA_EXCEEDED']];
  assert.equal((await push({ message: 'x' })).status, 429);
  answers = [[400, 'INVALID_ARGUMENT']];
  assert.equal((await push({ message: 'x' })).status, 502);
});

test('refuses what is not from the app', async () => {
  assert.equal((await push({ message: 'x' }, 'io.homeassistant.companion.android')).status, 400);
  assert.equal((await push({ message: '' })).status, 400);
  assert.equal((await push({ message: 'x', push_token: 'short' })).status, 400);
  assert.equal((await push({ message: 'x', push_token: { a: 1 } })).status, 400);
  assert.equal((await push({ message: 'x'.repeat(20000) })).status, 413);
  assert.equal((await fetch(`${BASE}/v1/push`, { method: 'POST', body: 'null' })).status, 400);
  assert.equal(sent.length, 0);
});

test('one phone cannot be flooded', async () => {
  const token = phone();
  const statuses = [];
  for (let i = 0; i < 70; i++) statuses.push((await push({ push_token: token, message: 'x' })).status);
  assert.ok(statuses.includes(429));
});
