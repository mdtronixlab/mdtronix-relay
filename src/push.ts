// Alerts to the Smart Nivas app while it is closed: a home's Home Assistant posts them here, and Google
// (Firebase Cloud Messaging) brings them to the phone. Home Assistant's own mobile_app part sends them in its
// own form, to the address that the app gave it as `push_url`:
// https://developers.home-assistant.io/docs/api/native-app-integration/notifications
//
// There is no account in that form. The phone's token is the permission: only the app and the homes it signed
// in to know it, and it can't be guessed. Nothing is stored here, and the text of an alert is never logged.
//
// https://firebase.google.com/docs/reference/fcm/rest/v1/projects.messages

import type { Env } from './env';
import { json, jsonError } from './http';
import { nowSeconds, sha256Hex, signGoogleServiceAccountJwt } from './crypto';
import { checkLimit, clientKey } from './ratelimit';

const APP_ID = 'com.mdtronix.smartnivas';
const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const FCM_URL = 'https://fcm.googleapis.com';
const FCM_SCOPE = 'https://www.googleapis.com/auth/firebase.messaging';
const EXPIRY_SAFETY_MARGIN_S = 60;
const MAX_BODY_BYTES = 16 * 1024;
// Home Assistant gives up after 10 seconds.
const GOOGLE_TIMEOUT_MS = 4_000;
// Google refuses a message above 4 KB. In bytes this leaves room for the rest, also in Hindi or Odia.
const MAX_TITLE = 120;
const MAX_TEXT = 800;
// A phone that is off gets the alert when it comes back within a day. After that, it is no longer news.
const TTL = '86400s';
/** The two kinds of notification that the app sets up on the phone. */
const DANGER_CHANNEL = 'danger';
const NORMAL_CHANNEL = 'alerts';

interface ServiceAccount {
  project_id: string;
  client_email: string;
  private_key: string;
}

/**
 * The key of the Firebase project itself, or else the one the relay already has for Google Home. That one may send
 * once it has the role "Firebase Cloud Messaging API Admin" in the project FCM_PROJECT_ID, and the Firebase Cloud
 * Messaging API is on in its own project: https://firebase.google.com/docs/cloud-messaging/send/v1-api
 */
function serviceAccount(env: Env): ServiceAccount | null {
  if (!env.FCM_SERVICE_ACCOUNT) {
    const { FCM_PROJECT_ID: project_id, GOOGLE_HOMEGRAPH_CLIENT_EMAIL: client_email, GOOGLE_HOMEGRAPH_PRIVATE_KEY: private_key } = env;
    return project_id && client_email && private_key ? { project_id, client_email, private_key } : null;
  }
  try {
    const key = JSON.parse(env.FCM_SERVICE_ACCOUNT) as Partial<ServiceAccount>;
    if (key.project_id && key.client_email && key.private_key) return key as ServiceAccount;
  } catch {
    // Said below, without the content.
  }
  console.error('FCM_SERVICE_ACCOUNT is not a service account key');
  return null;
}

// Kept for as long as this copy of the Worker lives. Google gives as many tokens as are asked for.
let cached: { email: string; token: string; expiresAt: number } | null = null;

async function googleToken(env: Env, account: ServiceAccount): Promise<string | null> {
  const now = nowSeconds();
  if (cached && cached.email === account.client_email && cached.expiresAt - EXPIRY_SAFETY_MARGIN_S > now) return cached.token;
  const assertion = await signGoogleServiceAccountJwt(account.private_key, {
    iss: account.client_email,
    scope: FCM_SCOPE,
    aud: TOKEN_URL,
    iat: now,
    exp: now + 3600,
  });
  const res = await fetch(env.DEV_GOOGLE_URL ? `${env.DEV_GOOGLE_URL}/token` : TOKEN_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }),
    signal: AbortSignal.timeout(GOOGLE_TIMEOUT_MS),
  });
  if (!res.ok) {
    console.error('fcm token exchange failed', res.status);
    return null;
  }
  const { access_token, expires_in } = (await res.json()) as { access_token: string; expires_in: number };
  cached = { email: account.client_email, token: access_token, expiresAt: now + expires_in };
  return access_token;
}

const text = (value: unknown, max: number): string =>
  typeof value === 'string' || typeof value === 'number' ? Array.from(String(value)).slice(0, max).join('') : '';

/** Home Assistant's form of an alert, in Google's form. `data` is what an automation can add to it. */
function toFcm(token: string, title: string, message: string, data: Record<string, unknown>) {
  const danger = data.channel === DANGER_CHANNEL;
  const tag = text(data.tag, 64);
  // A page of the app, and nothing else: an alert must not be able to open a website.
  const wanted = text(data.clickAction ?? data.url, 200);
  const page = /^\/[a-z0-9][\w\-./?=&%]*$/i.test(wanted) ? wanted : '';
  return {
    message: {
      token,
      notification: { ...(title && { title }), body: message },
      ...(page && { data: { page } }),
      android: {
        priority: 'HIGH',
        ttl: TTL,
        notification: { channel_id: danger ? DANGER_CHANNEL : NORMAL_CHANNEL, ...(tag && { tag }) },
      },
    },
  };
}

/** Home Assistant shows `message` in its log. */
const refuse = (status: number, error: string, message: string) => json(status, { error, message });

/** POST /v1/push. Body: { message, title?, data?, push_token, registration_info: { app_id, … } }. */
export async function push(request: Request, env: Env): Promise<Response> {
  const limited = await checkLimit(env, 'RL_PUSH', `ip:${clientKey(request)}`);
  if (limited) return limited;
  if (Number(request.headers.get('content-length') ?? 0) > MAX_BODY_BYTES) return jsonError(413, 'request_too_large');
  const raw = await request.text();
  if (new TextEncoder().encode(raw).byteLength > MAX_BODY_BYTES) return jsonError(413, 'request_too_large');

  let body: { message?: unknown; title?: unknown; data?: unknown; push_token?: unknown; registration_info?: { app_id?: unknown } } | null;
  try {
    body = JSON.parse(raw);
  } catch {
    return jsonError(400, 'invalid_request');
  }
  const token = body?.push_token;
  if (typeof token !== 'string' || !/^[\w:\-]{20,4096}$/.test(token)) return jsonError(400, 'invalid_request');
  if (body?.registration_info?.app_id !== APP_ID) return jsonError(400, 'unknown_app');
  const message = text(body.message, MAX_TEXT);
  if (!message) return jsonError(400, 'invalid_request');
  // Orders to the app itself, such as "clear_notification". A closed app can't follow them, and they are not for reading.
  if (/^(command_\w+|clear_notification|delete_alert|request_location_update|remove_channel)$/.test(message)) return json(202, { sent: false });

  const tooMany = await checkLimit(env, 'RL_PUSH', `token:${await sha256Hex(token)}`);
  if (tooMany) return tooMany;

  const account = serviceAccount(env);
  if (!account) return refuse(503, 'not_configured', 'Alerts are not set up on the MDtronix server');
  const data = typeof body.data === 'object' && body.data !== null ? (body.data as Record<string, unknown>) : {};
  const wire = JSON.stringify(toFcm(token, text(body.title, MAX_TITLE), message, data));
  const url = `${env.DEV_GOOGLE_URL ?? FCM_URL}/v1/projects/${encodeURIComponent(account.project_id)}/messages:send`;

  try {
    let res: Response | null = null;
    // Twice at the most: Google can take back a token before its time.
    for (let i = 0; i < 2; i++) {
      const access = await googleToken(env, account);
      if (!access) return refuse(502, 'google_token_unavailable', 'Google did not accept the MDtronix server');
      res = await fetch(url, {
        method: 'POST',
        headers: { authorization: `Bearer ${access}`, 'content-type': 'application/json' },
        body: wire,
        signal: AbortSignal.timeout(GOOGLE_TIMEOUT_MS),
      });
      if (res.status !== 401) break;
      cached = null;
    }
    if (res?.ok) return json(201, { sent: true });
    const answer = (await res?.json().catch(() => null)) as { error?: { message?: string; details?: { errorCode?: string }[] } } | null;
    const code = answer?.error?.details?.find((d) => d.errorCode)?.errorCode ?? 'UNKNOWN';
    if (code === 'UNREGISTERED') return refuse(410, 'unregistered', 'The app was removed from this phone, or has not been opened for a long time');
    if (res?.status === 429) return refuse(429, 'rate_limited', 'Too many alerts to this phone');
    // Google's own words say what is missing, such as a role or an API. They hold nothing of the alert.
    console.error('fcm send failed', res?.status, code, answer?.error?.message?.slice(0, 300));
    return refuse(502, 'google_refused', 'Google did not take the alert');
  } catch {
    return refuse(502, 'google_unreachable', 'Google could not be reached');
  }
}
