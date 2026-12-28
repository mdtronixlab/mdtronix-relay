// End-to-end test of the Smart Nivas app's sign-in, POST /v1/app/login, against a local relay.
// Run with `npm test`.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import WebSocket from 'ws';

const PORT = 8801;
const BASE = `http://127.0.0.1:${PORT}`;
const ADMIN_TOKEN = 'testadmin';
const PASSWORD = 'correct horse';
const PERSIST_TO = `.wrangler/test-state-${PORT}`;
const cwd = fileURLToPath(new URL('..', import.meta.url));

let dev;

before(async () => {
  spawnSync('npx', ['wrangler', 'd1', 'migrations', 'apply', 'mdtronix-customers', '--local', '--persist-to', PERSIST_TO], { cwd, shell: true, stdio: 'ignore' });
  dev = spawn(
    'npx',
    ['wrangler', 'dev', '--port', String(PORT), '--local', '--persist-to', PERSIST_TO, '--var', 'DEV_LOGIN:true', '--var', `ADMIN_TOKEN:${ADMIN_TOKEN}`],
    { cwd, shell: true, stdio: 'ignore' },
  );
  for (let i = 0; i < 90; i++) {
    if (await fetch(`${BASE}/healthz`).then((r) => r.ok, () => false)) return;
    await new Promise((r) => setTimeout(r, 1000));
  }
  throw new Error('relay did not start');
});

after(() => {
  if (!dev) return;
  if (process.platform === 'win32') spawnSync('taskkill', ['/pid', String(dev.pid), '/T', '/F']);
  else dev.kill();
});

const post = (path, body, headers = {}) =>
  fetch(BASE + path, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });
const admin = (path, body) => post(path, body, { authorization: `Bearer ${ADMIN_TOKEN}` });
const appLogin = (email, password = PASSWORD, headers) => post('/v1/app/login', { email, password }, headers);

async function account(name, { approved = true } = {}) {
  const email = `${name}-${Date.now()}@example.test`;
  const form = new URLSearchParams({ email, password: PASSWORD, password_confirm: PASSWORD, next: '/account' });
  const res = await fetch(`${BASE}/register`, { method: 'POST', headers: { origin: 'https://relay.mdtronix.online' }, body: form, redirect: 'manual' });
  assert.equal(res.status, 200);
  if (approved) assert.equal((await admin('/v1/admin/approved-emails', { email, action: 'approve' })).status, 200);
  return email;
}

function connectHome(token) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${PORT}/v1/tunnel`, { headers: { authorization: `Bearer ${token}`, 'x-mdt-protocol': '1' } });
    ws.once('open', () => resolve(ws));
    ws.once('error', reject);
  });
}

test('an account without a home signs in, and stays without one', async () => {
  const email = await account('nohome');
  for (let i = 0; i < 2; i++) {
    const res = await appLogin(email);
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { remote_url: null, access: false });
  }
  // Signing in to the app must not use up the first link of the home.
  assert.equal((await post('/v1/ha/login', { email, password: PASSWORD })).status, 200);
});

test('returns the address of the home, and leaves its tunnel connected', async () => {
  const email = await account('home');
  const link = await (await post('/v1/ha/login', { email, password: PASSWORD })).json();
  const ws = await connectHome(link.tunnel_token);
  let closed = false;
  ws.once('close', () => { closed = true; });

  const res = await appLogin(` ${email.toUpperCase()} `);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.deepEqual(body, { remote_url: link.remote_url, access: true });

  await new Promise((r) => setTimeout(r, 1000));
  assert.equal(closed, false, 'the tunnel stays open');
  ws.close();
  (await connectHome(link.tunnel_token)).close();
});

test('says when the plan is not active', async () => {
  const email = await account('lapsed');
  const link = await (await post('/v1/ha/login', { email, password: PASSWORD })).json();
  assert.equal((await admin('/v1/admin/subscription', { email, action: 'suspend' })).status, 200);
  assert.deepEqual(await (await appLogin(email)).json(), { remote_url: link.remote_url, access: false });
});

test('refuses wrong details with a reason and no address', async () => {
  const email = await account('wrong');
  const pending = await account('pending', { approved: false });
  for (const [res, status, error] of [
    [await appLogin(email, 'wrong password'), 401, 'wrong_password'],
    [await appLogin(`nobody-${Date.now()}@example.test`), 401, 'unknown_email'],
    [await appLogin(pending), 403, 'not_approved'],
    [await post('/v1/app/login', { email }), 400, 'invalid_request'],
    [await post('/v1/app/login', null), 400, 'invalid_request'],
  ]) {
    assert.equal(res.status, status);
    assert.deepEqual(await res.json(), { error });
  }
});

test('only the preview on this computer may call it from a web page', async () => {
  const allowed = async (origin) => {
    const preflight = await fetch(`${BASE}/v1/app/login`, { method: 'OPTIONS', headers: { origin, 'access-control-request-method': 'POST' } });
    const res = await appLogin('nobody@example.test', 'x', { origin });
    assert.equal(preflight.status, 204);
    assert.equal(res.headers.get('access-control-allow-origin'), preflight.headers.get('access-control-allow-origin'));
    return res.headers.get('access-control-allow-origin');
  };
  assert.equal(await allowed('http://localhost:8081'), 'http://localhost:8081');
  assert.equal(await allowed('https://evil.example'), null);
  assert.equal(await allowed('http://localhost.evil.example'), null);
});

test('limits how often it can be tried', async () => {
  const statuses = [];
  for (let i = 0; i < 25; i++) statuses.push((await post('/v1/app/login', {})).status);
  assert.ok(statuses.includes(429));
});
