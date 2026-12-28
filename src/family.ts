// The people who share a home in the Smart Nivas app, managed by its owner from the app. See migrations/0011.
//
// Being a member only gives the address of the home. What lets a person control it is their own user in the
// home's Home Assistant, so removing a member here doesn't sign out a phone that is signed in there already.

import { isApprovedEmail } from './approval';
import { forPreview } from './app_login';
import { nowSeconds, randomId } from './crypto';
import type { Env } from './env';
import { json, jsonError } from './http';
import { hashPassword } from './password';
import { authenticateCustomer, MIN_PASSWORD_LENGTH } from './password_auth';
import { checkLimit, clientKey } from './ratelimit';

const MOST_MEMBERS = 10;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

interface Member {
  id: string;
  email: string;
  created_here: number;
}

/** OPTIONS and POST /v1/app/family. */
export async function appFamily(request: Request, env: Env): Promise<Response> {
  return forPreview(request, await family(request, env));
}

/**
 * Body: { email, password, action: 'list' | 'add' | 'set_password' | 'remove', member?: { email, password? } }.
 * The email and password are the owner's, asked for each time: the app keeps no MDtronix session.
 * 200 { members: [{ email, can_set_password }] }, as they are after the change.
 */
async function family(request: Request, env: Env): Promise<Response> {
  const limited = await checkLimit(env, 'RL_APP_LOGIN', clientKey(request));
  if (limited) return limited;

  let body: { email?: unknown; password?: unknown; action?: unknown; member?: { email?: unknown; password?: unknown } } | null;
  try {
    body = await request.json();
  } catch {
    return jsonError(400, 'invalid_request');
  }
  if (typeof body?.email !== 'string' || typeof body.password !== 'string') return jsonError(400, 'invalid_request');

  const db = env.CUSTOMERS;
  const auth = await authenticateCustomer(db, body.email, body.password);
  if (!auth.ok) {
    const refused = auth.reason === 'not_approved' || auth.reason === 'account_suspended';
    return jsonError(refused ? 403 : 401, auth.reason);
  }
  const home = await db.prepare('SELECT subdomain FROM instances WHERE customer_id = ?').bind(auth.customerId).first<{ subdomain: string }>();
  if (!home) return jsonError(403, 'not_owner');

  if (body.action !== 'list') {
    if (typeof body.member?.email !== 'string') return jsonError(400, 'invalid_request');
    const email = body.member.email.trim().toLowerCase();
    const password = typeof body.member.password === 'string' ? body.member.password : '';
    let error: string | null;
    if (body.action === 'add') error = await addMember(db, home.subdomain, email, password);
    else if (body.action === 'set_password') error = await setMemberPassword(db, home.subdomain, email, password);
    else if (body.action === 'remove') error = await removeMember(db, home.subdomain, email);
    else error = 'invalid_request';
    if (error) return jsonError(400, error);
  }
  const members = await membersOf(db, home.subdomain);
  return json(200, { members: members.map((m) => ({ email: m.email, can_set_password: m.created_here === 1 })) });
}

async function membersOf(db: D1Database, instance: string): Promise<Member[]> {
  const rows = await db
    .prepare(
      `SELECT c.id, c.email, m.created_here FROM home_members m JOIN customers c ON c.id = m.member_id
       WHERE m.instance = ? ORDER BY m.created_at, c.email`,
    )
    .bind(instance)
    .all<Member>();
  return rows.results ?? [];
}

/** Returns what is wrong, or null. */
async function addMember(db: D1Database, instance: string, email: string, password: string): Promise<string | null> {
  if (!EMAIL_RE.test(email)) return 'invalid_email';
  if (password.length < MIN_PASSWORD_LENGTH) return 'invalid_password';
  const members = await membersOf(db, instance);
  if (members.some((m) => m.email.toLowerCase() === email)) return 'already_member';
  if (members.length >= MOST_MEMBERS) return 'too_many_members';

  const now = nowSeconds();
  const add = (id: string, createdHere: 0 | 1) =>
    db.prepare('INSERT INTO home_members (member_id, instance, created_here, created_at) VALUES (?, ?, ?, ?)').bind(id, instance, createdHere, now);

  const existing = await db.prepare('SELECT id FROM customers WHERE email = ?').bind(email).first<{ id: string }>();
  if (existing) {
    // Somebody's own account: it takes their password. Otherwise anybody could send its owner's app to another
    // home, whose sign-in page would then ask for the password of theirs.
    const proof = await authenticateCustomer(db, email, password, { members: 'pending' });
    if (!proof.ok) return 'account_exists';
    if (await db.prepare('SELECT 1 FROM instances WHERE customer_id = ?').bind(proof.customerId).first()) return 'has_home';
    if (await db.prepare('SELECT 1 FROM home_members WHERE member_id = ?').bind(proof.customerId).first()) return 'other_home';
    await add(proof.customerId, 0).run();
    return null;
  }

  const id = randomId();
  await db.batch([
    db
      .prepare(
        `INSERT INTO customers (id, google_sub, email, email_verified, password_hash, status, created_at, updated_at, last_login_at)
         VALUES (?, ?, ?, 1, ?, 'active', ?, ?, NULL)`,
      )
      .bind(id, `local:${id}`, email, await hashPassword(password), now, now),
    add(id, 1),
  ]);
  return null;
}

/** Only for an account that the owner made, and that never became a customer of its own. */
async function setMemberPassword(db: D1Database, instance: string, email: string, password: string): Promise<string | null> {
  if (password.length < MIN_PASSWORD_LENGTH) return 'invalid_password';
  const member = (await membersOf(db, instance)).find((m) => m.email.toLowerCase() === email);
  if (!member) return 'not_member';
  if (!member.created_here || (await isApprovedEmail(db, email))) return 'not_yours';
  await db.prepare('UPDATE customers SET password_hash = ?, updated_at = ? WHERE id = ?').bind(await hashPassword(password), nowSeconds(), member.id).run();
  return null;
}

async function removeMember(db: D1Database, instance: string, email: string): Promise<string | null> {
  const member = (await membersOf(db, instance)).find((m) => m.email.toLowerCase() === email);
  if (!member) return 'not_member';
  const statements = [db.prepare('DELETE FROM home_members WHERE member_id = ? AND instance = ?').bind(member.id, instance)];
  // An account made for this home alone goes with it, so the same email can be added again.
  if (member.created_here && !(await isApprovedEmail(db, email))) statements.push(db.prepare('DELETE FROM customers WHERE id = ?').bind(member.id));
  await db.batch(statements);
  return null;
}
