// Email+password check for the Smart Nivas app. It only tells the app where the customer's home is: the app
// then opens the home's own Home Assistant sign-in page, which is what lets it control anything.
//
// It must never issue or revoke a tunnel token. POST /v1/ha/login does, and would disconnect the home.

import { allowsAccess, type SubscriptionRow } from './billing';
import { nowSeconds } from './crypto';
import type { Env } from './env';
import { json, jsonError } from './http';
import { authenticateCustomer } from './password_auth';
import { checkLimit, clientKey } from './ratelimit';

/** The app's browser preview on a developer's own computer. The app on a phone sends no Origin and needs no CORS. */
const PREVIEW_ORIGIN = /^http:\/\/(localhost|127\.0\.0\.1)(:\d{1,5})?$/;

export function forPreview(request: Request, response: Response): Response {
  response.headers.append('vary', 'Origin');
  const origin = request.headers.get('origin');
  if (origin && PREVIEW_ORIGIN.test(origin)) response.headers.set('access-control-allow-origin', origin);
  return response;
}

/** OPTIONS /v1/app/login and /v1/app/family. */
export function appLoginPreflight(request: Request): Response {
  const headers = { 'access-control-allow-headers': 'content-type', 'access-control-allow-methods': 'POST' };
  return forPreview(request, new Response(null, { status: 204, headers }));
}

/**
 * POST /v1/app/login. Body: { email, password }.
 * 200 { remote_url, access }: remote_url is of their own home, or of the one they are a family member of. It is null without either, access is whether the plan is active.
 */
export async function appLogin(request: Request, env: Env): Promise<Response> {
  return forPreview(request, await login(request, env));
}

async function login(request: Request, env: Env): Promise<Response> {
  const limited = await checkLimit(env, 'RL_APP_LOGIN', clientKey(request));
  if (limited) return limited;

  let body: { email?: unknown; password?: unknown } | null;
  try {
    body = await request.json();
  } catch {
    return jsonError(400, 'invalid_request');
  }
  if (typeof body?.email !== 'string' || typeof body.password !== 'string') return jsonError(400, 'invalid_request');

  const auth = await authenticateCustomer(env.CUSTOMERS, body.email, body.password, { members: 'allowed' });
  if (!auth.ok) {
    const refused = auth.reason === 'not_approved' || auth.reason === 'account_suspended';
    return jsonError(refused ? 403 : 401, auth.reason);
  }

  const home = await env.CUSTOMERS.prepare(
    `SELECT i.subdomain, s.status, s.trial_ends_at, s.current_period_end
     FROM instances i
     JOIN customers c ON c.id = i.customer_id AND c.status = 'active'
     LEFT JOIN subscriptions s ON s.customer_id = i.customer_id
     WHERE i.customer_id = ?1 OR i.subdomain = (SELECT instance FROM home_members WHERE member_id = ?1)
     ORDER BY i.customer_id = ?1 DESC LIMIT 1`,
  )
    .bind(auth.customerId)
    .first<SubscriptionRow & { subdomain: string }>();
  return json(200, {
    remote_url: home ? `https://${home.subdomain}.${env.INSTANCE_DOMAIN}` : null,
    access: allowsAccess(home, nowSeconds()),
  });
}
