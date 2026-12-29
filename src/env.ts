export interface Env {
  CUSTOMERS: D1Database;
  TUNNEL: DurableObjectNamespace;
  /** Public origin of the relay, e.g. https://relay.mdtronix.online. Used for redirects and the origin check. */
  PUBLIC_ORIGIN: string;
  /** Host HA connects to for the tunnel, e.g. relay.mdtronix.online. */
  TUNNEL_PUBLIC_HOST: string;
  /** Parent domain for customer remote URLs, e.g. mdtronix.online. */
  INSTANCE_DOMAIN: string;
  /** Largest proxied WebSocket message, in bytes, either way. Unset uses DEFAULT_WS_MESSAGE_BYTES; see src/frames.ts. */
  MAX_WS_MESSAGE_BYTES?: string;
  /** Local development only. Must never be set in production, because it enables a login with no password. */
  DEV_LOGIN?: string;
  /** Secret: bearer token for the operator API (/v1/admin/subscription). Set with `wrangler secret put ADMIN_TOKEN`. */
  ADMIN_TOKEN: string;
  /** Voice platform client IDs and secrets (set when the platform consoles are configured). */
  GOOGLE_VOICE_CLIENT_ID?: string;
  GOOGLE_VOICE_CLIENT_SECRET?: string;
  ALEXA_CLIENT_ID?: string;
  ALEXA_CLIENT_SECRET?: string;
  /** The skill's "Send Alexa Events" LWA client ID (public). Used with ALEXA_LWA_CLIENT_SECRET to get a
   *  client-credentials token for proactive ChangeReport events. */
  ALEXA_LWA_CLIENT_ID?: string;
  /** Secret: `wrangler secret put ALEXA_LWA_CLIENT_SECRET`. */
  ALEXA_LWA_CLIENT_SECRET?: string;
  /** Service account for Google Home proactive state reporting (Home Graph API), project mdtronix-cloud.
   *  The client_email from the service account's JSON key (public-ish, but keep both as secrets together). */
  GOOGLE_HOMEGRAPH_CLIENT_EMAIL?: string;
  /** Secret: the service account JSON key's private_key field (PEM), `wrangler secret put GOOGLE_HOMEGRAPH_PRIVATE_KEY`. */
  GOOGLE_HOMEGRAPH_PRIVATE_KEY?: string;
  /** The Firebase project of the Smart Nivas app, for alerts (push.ts). */
  FCM_PROJECT_ID?: string;
  /** Secret, only when the Google Home key is not used for alerts: the whole JSON key file of a service account of the Smart Nivas Firebase project, for alerts to the app
   *  (push.ts): `wrangler secret put FCM_SERVICE_ACCOUNT`. */
  FCM_SERVICE_ACCOUNT?: string;
  /** Local tests only: a stand-in for Google in push.ts. Must never be set in production. */
  DEV_GOOGLE_URL?: string;
  /** Rate-limit bindings, declared in wrangler.jsonc. */
  RL_LOGIN: RateLimit;
  RL_HA_LOGIN: RateLimit;
  RL_APP_LOGIN: RateLimit;
  RL_PUSH: RateLimit;
}
