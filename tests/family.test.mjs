// End-to-end test of family members, POST /v1/app/family, against a local relay.
// Run with `npm test`.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import WebSocket from 'ws';

const PORT = 8811;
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

const once = (path, body, headers) =>
  fetch(BASE + path, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });
/** The app's requests are limited to 20 a minute, so this waits for the next minute when it has to. */
async function post(path, body, headers = {}) {
  let res = await once(path, body, headers);
  while (res.status === 429) {
    await new Promise((r) => setTimeout(r, 5000));
    res = await once(path, body, headers);
  }
  return res;
}
const admin = (path, body) => post(path, body, { authorization: `Bearer ${ADMIN_TOKEN}` });
const family = (email, action, member, password = PASSWORD) => post('/v1/app/family', { email, password, action, member });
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

const home = async (name) => {
  const email = await account(name);
  const link = await (await post('/v1/ha/login', { email, password: PASSWORD })).json();
  return { email, url: link.remote_url };
};
const person = (name) => `${name}-${Date.now()}@example.test`;
const refused = async (res, status, error) => {
  assert.equal(res.status, status);
  assert.deepEqual(await res.json(), { error });
};

const UNKNOWN = 'unknown_email';
const WRONG = 'wrong_password';

test('the owner adds a family member, who finds the home with a password of their own', async () => {
  const { email: owner, url } = await home('owner');
  const asha = person('asha');
  await refused(await appLogin(asha, 'asha has a key'), 401, UNKNOWN);
  const res = await family(owner, 'add', { email: ` ${asha.toUpperCase()} `, password: 'asha has a key' });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { members: [{ email: asha, can_set_password: true }] });
  assert.deepEqual(await (await appLogin(asha, 'asha has a key')).json(), { remote_url: url, access: true });
  await refused(await family(owner, 'add', { email: asha, password: 'asha has a key' }), 400, 'already_member');

  // A member is not a customer.
  await refused(await post('/v1/ha/login', { email: asha, password: 'asha has a key' }), 403, 'not_approved');
  await refused(await family(asha, 'list', undefined, 'asha has a key'), 403, 'not_approved');

  assert.equal((await family(owner, 'set_password', { email: asha, password: 'another key' })).status, 200);
  await refused(await appLogin(asha, 'asha has a key'), 401, WRONG);
  assert.equal((await appLogin(asha, 'another key')).status, 200);

  assert.deepEqual(await (await family(owner, 'remove', { email: asha })).json(), { members: [] });
  await refused(await appLogin(asha, 'another key'), 401, UNKNOWN);
  assert.equal((await family(owner, 'add', { email: asha, password: 'third key here' })).status, 200);
});

test('an account that exists joins only with its own password, and keeps it', async () => {
  const [{ email: owner, url }, { email: neighbour }] = [await home('owner2'), await home('neighbour')];
  const ravi = await account('ravi');
  await refused(await family(owner, 'add', { email: ravi, password: 'a guess at it' }), 400, 'account_exists');
  assert.deepEqual(await (await appLogin(ravi)).json(), { remote_url: null, access: false });
  assert.deepEqual(await (await family(owner, 'add', { email: ravi, password: PASSWORD })).json(), { members: [{ email: ravi, can_set_password: false }] });
  assert.deepEqual(await (await appLogin(ravi)).json(), { remote_url: url, access: true });
  await refused(await family(owner, 'set_password', { email: ravi, password: 'taken over' }), 400, 'not_yours');
  await refused(await family(neighbour, 'add', { email: ravi, password: PASSWORD }), 400, 'other_home');
  await refused(await family(neighbour, 'remove', { email: ravi }), 400, 'not_member');
  await refused(await family(owner, 'add', { email: neighbour, password: PASSWORD }), 400, 'has_home');
  assert.equal((await family(owner, 'remove', { email: ravi })).status, 200);
  assert.deepEqual(await (await appLogin(ravi)).json(), { remote_url: null, access: false });
});

test('refuses others, bad details, and follows the plan of the home', async () => {
  const { email: owner, url } = await home('owner3');
  await refused(await family(owner, 'list', undefined, 'wrong password'), 401, WRONG);
  await refused(await family(await account('nohome3'), 'list'), 403, 'not_owner');
  await refused(await family(owner, 'add', { email: 'nonsense', password: 'long enough' }), 400, 'invalid_email');
  await refused(await family(owner, 'add', { email: person('meera'), password: 'short' }), 400, 'invalid_password');
  await refused(await family(owner, 'explode', { email: owner }), 400, 'invalid_request');
  const meera = person('meera');
  assert.equal((await family(owner, 'add', { email: meera, password: 'long enough' })).status, 200);
  assert.equal((await admin('/v1/admin/subscription', { email: owner, action: 'suspend' })).status, 200);
  assert.deepEqual(await (await appLogin(meera, 'long enough')).json(), { remote_url: url, access: false });
});
