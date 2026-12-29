// One Durable Object per customer instance. Holds the HA tunnel WebSocket and proxies
// browser requests through it. Wire format: src/frames.ts. Spec: PROTOCOL.md section 2.
//
// Internal paths, only reachable from the Worker (src/index.ts):
//   /__attach  upgrade: Home Assistant connects its tunnel here
//   /__close   POST: close the tunnel (token revoked or unlinked)
//   /__proxy/* any path: forwarded to Home Assistant
//   /__voice   POST {platform, body}: one voice request, answered by Home Assistant (section 2.5)
//
// The HA socket uses the WebSocket hibernation API, so an idle tunnel doesn't keep the
// Durable Object in memory. Browser WebSockets are accepted normally, and stay in memory
// while open. In-flight streams live in memory, and an in-flight request keeps the object awake.

import { accessStateFor, type AccessState } from './billing';
import type { Env } from './env';
import { json } from './http';
import {
  CF_MAX_WS_MESSAGE_BYTES,
  decodeData,
  encodeData,
  encodeWsMessage,
  MAX_REQUEST_BYTES,
  MAX_STREAMS,
  MAX_VOICE_REPLY_BYTES,
  MAX_VOICE_REQUEST_BYTES,
  OP_BINARY,
  OP_TEXT,
  PING_INTERVAL_S,
  PONG_TIMEOUT_S,
  PROTOCOL_VERSION,
  RELAY_CAPS,
  RESPONSE_TIMEOUT_MS,
  requestHeaders,
  responseHeaders,
  VOICE_PLATFORMS,
  VOICE_TIMEOUT_MS,
  wireCloseCode,
  WS_CLOSE_TOO_BIG,
  wsMessageLimit,
  type HaMessage,
  type HeaderMap,
  type RelayMessage,
  type VoicePlatform,
} from './frames';

interface HttpStream {
  kind: 'http';
  resolveHead: (response: Response) => void;
  rejectHead: (reason: string) => void;
  controller?: ReadableStreamDefaultController<Uint8Array>;
}

interface WsStream {
  kind: 'ws';
  browser: WebSocket;
  ready: boolean;
  resolveAccept: () => void;
  rejectAccept: (reason: string) => void;
  pending: Array<{ text: boolean; data: Uint8Array }>;
}

type Stream = HttpStream | WsStream;

interface VoiceReply {
  status: number;
  body: string;
}

const HA_TAG = 'ha';
// How long an access decision is reused before the database is asked again. Suspensions also clear it at once.
const ACCESS_CACHE_MS = 60 * 1000;
// Re-check the subscription this often while the tunnel is up, so a suspension takes effect within minutes.
const ACCESS_CHECK_INTERVAL_MS = 5 * 60 * 1000;
// The runtime recycles this object now and then, which drops the tunnel, and Home Assistant reconnects within
// a couple of seconds. A voice request that lands in that gap waits this long for it, instead of telling
// Google or Alexa that the home is offline.
const RECONNECT_GRACE_MS = 4_000;
const NULL_BODY_STATUSES = new Set([204, 205, 304]);
const TEXT_DECODER = new TextDecoder();
const TEXT_ENCODER = new TextEncoder();

export class TunnelDO {
  private streams = new Map<number, Stream>();
  private voicePending = new Map<number, (reply: VoiceReply) => void>();
  // Voice requests waiting for Home Assistant to reconnect. Each is woken by the next hello.
  private helloWaiters = new Set<() => void>();
  private accessCache: { at: number; state: AccessState } | undefined;
  private nextId = 1;
  private maxWsMessageBytes: number;

  constructor(
    private state: DurableObjectState,
    private env: Env,
  ) {
    this.maxWsMessageBytes = wsMessageLimit(env.MAX_WS_MESSAGE_BYTES);
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === '/__attach') return this.attach(request);
    if (url.pathname === '/__close') return this.closeTunnel('revoked');
    if (url.pathname === '/__invalidate') {
      this.accessCache = undefined;
      return new Response('ok');
    }
    if (url.pathname === '/__voice') return this.voice(request, request.headers.get('x-mdt-instance') ?? '');
    if (url.pathname === '/__status') return json(200, { connected: this.haSocket() !== null });
    if (url.pathname.startsWith('/__proxy')) {
      const state = await this.accessFor(request.headers.get('x-mdt-instance') ?? '');
      if (state === 'missing') return new Response('Not found', { status: 404 });
      if (state === 'inactive') {
        return new Response('Remote access is not active for this home.', { status: 402 });
      }
      const path = url.pathname.slice('/__proxy'.length) || '/';
      // No leading "?": the HA tunnel client adds its own when it rebuilds the local URL
      // (tunnel.py: f"?{query}" if query else ""). Sending it here too doubled it ("??token=..."),
      // which broke anything relying on a query string being parsed correctly — notably HA's signed
      // path tokens (integration brand icons, camera snapshots), which it then silently refused.
      return this.proxy(request, path, url.search.slice(1));
    }
    return new Response('not found', { status: 404 });
  }

  // HA side ----------------------------------------------------------------

  /** Access for this home, reused from memory for a minute. The database is asked only when the cache is stale. */
  private async accessFor(subdomain: string): Promise<AccessState> {
    const now = Date.now();
    if (this.accessCache && now - this.accessCache.at < ACCESS_CACHE_MS) return this.accessCache.state;
    const state = await accessStateFor(this.env.CUSTOMERS, subdomain, Math.floor(now / 1000));
    this.accessCache = { at: now, state };
    return state;
  }

  /**
   * The live Home Assistant tunnel. A replaced or dropped socket can stay listed after it closes, and
   * sending on it throws, so only an open socket counts, and the most recently attached one wins.
   */
  private haSocket(): WebSocket | null {
    let live: WebSocket | null = null;
    let liveSince = -1;
    for (const ws of this.state.getWebSockets(HA_TAG)) {
      if (ws.readyState !== WebSocket.READY_STATE_OPEN) continue;
      const since = (ws.deserializeAttachment() as { attachedAt?: number } | null)?.attachedAt ?? 0;
      if (since > liveSince) {
        live = ws;
        liveSince = since;
      }
    }
    return live;
  }

  private async attach(request: Request): Promise<Response> {
    if (request.headers.get('upgrade')?.toLowerCase() !== 'websocket') {
      return new Response('expected websocket', { status: 426 });
    }
    const instance = request.headers.get('x-mdt-instance') ?? '';

    // A new connection replaces any old one for this instance.
    for (const old of this.state.getWebSockets(HA_TAG)) old.close(4001, 'replaced');

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    this.state.acceptWebSocket(server, [HA_TAG]);
    server.serializeAttachment({ attachedAt: Date.now() });
    await this.state.storage.put({ instance, lastPongAt: Date.now(), lastAccessCheckAt: Date.now() });
    await this.state.storage.setAlarm(Date.now() + PING_INTERVAL_S * 1000);

    return new Response(null, { status: 101, webSocket: client });
  }

  private closeTunnel(reason: string): Response {
    const ha = this.haSocket();
    if (ha) ha.close(4001, reason);
    return new Response('ok');
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message === 'string') {
      let msg: HaMessage;
      try {
        msg = JSON.parse(message) as HaMessage;
      } catch {
        ws.close(4000, 'invalid json');
        return;
      }
      await this.onControl(ws, msg);
      return;
    }
    this.onData(message);
  }

  async webSocketClose(ws: WebSocket, code?: number, reason?: string): Promise<void> {
    if (code === WS_CLOSE_TOO_BIG) {
      // Cloudflare refused a frame from Home Assistant, which took every stream down. It doesn't report the size.
      const instance = (await this.state.storage.get<string>('instance')) ?? '';
      logTooBig({ hop: 'tunnel client to relay', instance, limit: CF_MAX_WS_MESSAGE_BYTES, reason });
    }
    // A replaced socket finishing its close doesn't concern the requests already riding on its successor.
    const live = this.haSocket();
    if (live && live !== ws) return;
    this.dropWaiting();
  }

  /** Answers everything that waits on Home Assistant, since it can't any more. */
  private dropWaiting(): void {
    // Fail every stream, since HA can't answer them now.
    for (const [id, stream] of this.streams) this.failStream(id, stream, 'home assistant disconnected');
    this.streams.clear();
    // Voice requests waiting on HA get an answer now instead of timing out.
    for (const resolve of this.voicePending.values()) resolve(homeOfflineReply());
    this.voicePending.clear();
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    await this.webSocketClose(ws);
  }

  private async onControl(ws: WebSocket, msg: HaMessage): Promise<void> {
    switch (msg.t) {
      case 'hello': {
        if (msg.v !== PROTOCOL_VERSION) {
          ws.close(4002, 'unsupported protocol');
          return;
        }
        // Older clients don't send caps, so they simply get no voice requests.
        await this.state.storage.put('voice', Array.isArray(msg.caps) && msg.caps.includes('voice'));
        const instance = (await this.state.storage.get<string>('instance')) ?? '';
        const ready: RelayMessage = {
          t: 'ready',
          instance,
          max_streams: MAX_STREAMS,
          max_ws_message_bytes: this.maxWsMessageBytes,
          caps: RELAY_CAPS,
        };
        ws.send(JSON.stringify(ready));
        for (const wake of [...this.helloWaiters]) wake();
        return;
      }
      case 'ping':
        ws.send(JSON.stringify({ t: 'pong' } satisfies RelayMessage));
        return;
      case 'pong':
        await this.state.storage.put('lastPongAt', Date.now());
        return;
      case 'res': {
        const stream = this.streams.get(msg.id);
        if (!stream || stream.kind !== 'http') return;
        // Building one of these with a body throws, which would leave the browser waiting for a 504.
        if (NULL_BODY_STATUSES.has(msg.status)) {
          stream.resolveHead(new Response(null, { status: msg.status, headers: responseHeaders(msg.headers) }));
          return;
        }
        const body = new ReadableStream<Uint8Array>({
          start: (controller) => {
            stream.controller = controller;
          },
          cancel: () => {
            // The browser went away. Tell HA to stop sending.
            this.streams.delete(msg.id);
            this.haSocket()?.send(JSON.stringify({ t: 'reset', id: msg.id, reason: 'client cancelled' } satisfies RelayMessage));
          },
        });
        const headers = responseHeaders(msg.headers);
        // "manual" says these bytes are already compressed. On the default, the runtime would compress them again
        // and the browser would decode once and show raw gzip.
        const encodeBody = headers.has('content-encoding') ? 'manual' : 'automatic';
        stream.resolveHead(new Response(body, { status: msg.status, headers, encodeBody }));
        return;
      }
      case 'end': {
        const stream = this.streams.get(msg.id);
        if (stream?.kind === 'http') {
          stream.controller?.close();
          this.streams.delete(msg.id);
        }
        return;
      }
      case 'ws_accept': {
        const stream = this.streams.get(msg.id);
        if (stream?.kind === 'ws') stream.resolveAccept();
        return;
      }
      case 'ws_close': {
        const stream = this.streams.get(msg.id);
        if (stream?.kind === 'ws') {
          stream.browser.close(wireCloseCode(msg.code), msg.reason ?? '');
          this.streams.delete(msg.id);
        }
        return;
      }
      case 'reset': {
        const stream = this.streams.get(msg.id);
        if (stream) this.failStream(msg.id, stream, msg.reason ?? 'reset by home assistant');
        this.streams.delete(msg.id);
        return;
      }
      case 'voice_res': {
        const resolve = this.voicePending.get(msg.id);
        if (!resolve) return;
        this.voicePending.delete(msg.id);
        resolve({ status: msg.status, body: typeof msg.body === 'string' ? msg.body : '' });
        return;
      }
    }
  }

  private onData(buffer: ArrayBuffer): void {
    const { id, payload } = decodeData(buffer);
    const stream = this.streams.get(id);
    if (!stream) return;

    if (stream.kind === 'http') {
      stream.controller?.enqueue(payload);
      return;
    }
    if (payload.byteLength === 0) return;
    const text = payload[0] === OP_TEXT;
    const data = payload.subarray(1);
    if (payload[0] !== OP_TEXT && payload[0] !== OP_BINARY) return;
    if (text) stream.browser.send(TEXT_DECODER.decode(data));
    else stream.browser.send(data);
  }

  private failStream(id: number, stream: Stream, reason: string): void {
    if (stream.kind === 'http') {
      if (stream.controller) stream.controller.error(new Error(reason));
      else stream.rejectHead(reason);
    } else {
      if (!stream.ready) stream.rejectAccept(reason);
      stream.browser.close(1011, reason.slice(0, 120));
    }
    void id;
  }

  /** Keepalive. The runtime calls this on the alarm set at attach time. */
  async alarm(): Promise<void> {
    const ha = this.haSocket();
    if (!ha) return;
    const lastPongAt = (await this.state.storage.get<number>('lastPongAt')) ?? 0;
    if (Date.now() - lastPongAt > PONG_TIMEOUT_S * 1000) {
      ha.close(4003, 'ping timeout');
      // A home that went silent may never answer the close, so don't wait for it.
      this.dropWaiting();
      return;
    }
    const now = Date.now();
    const lastAccessCheckAt = (await this.state.storage.get<number>('lastAccessCheckAt')) ?? 0;
    if (now - lastAccessCheckAt > ACCESS_CHECK_INTERVAL_MS) {
      const instance = (await this.state.storage.get<string>('instance')) ?? '';
      if ((await accessStateFor(this.env.CUSTOMERS, instance, Math.floor(now / 1000))) !== 'ok') {
        ha.close(4003, 'subscription inactive');
        return;
      }
      await this.state.storage.put('lastAccessCheckAt', now);
    }

    ha.send(JSON.stringify({ t: 'ping' } satisfies RelayMessage));
    await this.state.storage.setAlarm(Date.now() + PING_INTERVAL_S * 1000);
  }

  // Browser side ------------------------------------------------------------

  private allocId(): number {
    const id = this.nextId;
    this.nextId = this.nextId >= 0xfffffffe ? 1 : this.nextId + 1;
    return id;
  }

  private async proxy(request: Request, path: string, query: string): Promise<Response> {
    const ha = this.haSocket();
    if (!ha) return new Response('Home Assistant is offline.', { status: 503 });
    if (this.streams.size >= MAX_STREAMS) return new Response('Too many requests.', { status: 503 });

    const id = this.allocId();
    const forwardedFor = request.headers.get('x-mdt-client-ip') || request.headers.get('cf-connecting-ip');
    const forwardedHost = request.headers.get('x-mdt-public-host') || request.headers.get('host') || '';
    const headers = requestHeaders(request.headers, forwardedFor, forwardedHost);

    if (request.headers.get('upgrade')?.toLowerCase() === 'websocket') {
      return this.proxyWebSocket(ha, id, path, query, headers, request.headers.get('x-mdt-instance') ?? '');
    }
    return this.proxyHttp(ha, id, request, path, query, headers);
  }

  private async proxyHttp(
    ha: WebSocket,
    id: number,
    request: Request,
    path: string,
    query: string,
    headers: HeaderMap,
  ): Promise<Response> {
    let resolveHead!: (response: Response) => void;
    let rejectHead!: (reason: string) => void;
    const head = new Promise<Response>((resolve, reject) => {
      resolveHead = resolve;
      rejectHead = (reason) => reject(new Error(reason));
    });
    const stream: HttpStream = { kind: 'http', resolveHead, rejectHead };
    this.streams.set(id, stream);

    ha.send(JSON.stringify({ t: 'req', id, method: request.method, path, query, headers } satisfies RelayMessage));

    if (request.body) {
      const reader = request.body.getReader();
      let total = 0;
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          total += value.byteLength;
          if (total > MAX_REQUEST_BYTES) {
            this.abortStream(id, ha, 'request too large');
            return new Response('Request too large.', { status: 413 });
          }
          ha.send(encodeData(id, value));
        }
      } catch {
        this.abortStream(id, ha, 'client aborted');
        return new Response('Request aborted.', { status: 499 });
      }
    }
    ha.send(JSON.stringify({ t: 'end', id } satisfies RelayMessage));

    try {
      return await withTimeout(head, RESPONSE_TIMEOUT_MS);
    } catch {
      this.abortStream(id, ha, 'timed out');
      return new Response('Home Assistant did not respond in time.', { status: 504 });
    }
  }

  private abortStream(id: number, ha: WebSocket, reason: string): void {
    this.streams.delete(id);
    ha.send(JSON.stringify({ t: 'reset', id, reason } satisfies RelayMessage));
  }

  private async proxyWebSocket(
    ha: WebSocket,
    id: number,
    path: string,
    query: string,
    headers: HeaderMap,
    instance: string,
  ): Promise<Response> {
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    server.accept();

    let resolveAccept!: () => void;
    let rejectAccept!: (reason: string) => void;
    const accepted = new Promise<void>((resolve, reject) => {
      resolveAccept = resolve;
      rejectAccept = (reason) => reject(new Error(reason));
    });
    const stream: WsStream = {
      kind: 'ws',
      browser: server,
      ready: false,
      resolveAccept,
      rejectAccept,
      pending: [],
    };
    this.streams.set(id, stream);

    const forward = (text: boolean, data: Uint8Array) => {
      // Browser sockets aren't authenticated here, Home Assistant's own login runs inside the stream. Only this one
      // stream ends, so a visitor can't use a large message to take the home's tunnel down.
      if (data.byteLength > this.maxWsMessageBytes) {
        logTooBig({ hop: 'browser to relay', instance, stream: id, bytes: data.byteLength, limit: this.maxWsMessageBytes });
        server.close(WS_CLOSE_TOO_BIG, 'message too big');
        return;
      }
      const live = this.haSocket();
      if (live) live.send(encodeWsMessage(id, text, data));
    };
    server.addEventListener('message', (event) => {
      if (!stream.ready) {
        if (typeof event.data === 'string') stream.pending.push({ text: true, data: TEXT_ENCODER.encode(event.data) });
        else stream.pending.push({ text: false, data: new Uint8Array(event.data as ArrayBuffer) });
        return;
      }
      if (typeof event.data === 'string') forward(true, TEXT_ENCODER.encode(event.data));
      else forward(false, new Uint8Array(event.data as ArrayBuffer));
    });
    server.addEventListener('close', (event) => {
      if (event.code === WS_CLOSE_TOO_BIG) {
        logTooBig({ hop: 'browser to relay', instance, stream: id, limit: CF_MAX_WS_MESSAGE_BYTES, reason: event.reason });
      }
      this.haSocket()?.send(
        JSON.stringify({ t: 'ws_close', id, code: event.code, reason: event.reason } satisfies RelayMessage),
      );
      this.streams.delete(id);
    });

    ha.send(JSON.stringify({ t: 'ws_open', id, path, query, headers } satisfies RelayMessage));

    try {
      await withTimeout(accepted, RESPONSE_TIMEOUT_MS);
    } catch {
      this.streams.delete(id);
      server.close(1011, 'home assistant did not accept');
      return new Response('Home Assistant did not accept the connection.', { status: 502 });
    }

    stream.ready = true;
    for (const m of stream.pending) forward(m.text, m.data);
    stream.pending = [];
    return new Response(null, { status: 101, webSocket: client });
  }

  // Voice ------------------------------------------------------------------

  /** One voice request for this home. Request body: {"platform": "google" | "alexa", "body": "<JSON string>"}. */
  private async voice(request: Request, instance: string): Promise<Response> {
    const access = await this.accessFor(instance);
    if (access === 'missing') return new Response('Not found', { status: 404 });
    if (access === 'inactive') return new Response('Remote access is not active for this home.', { status: 402 });

    const parsed = await readVoiceRequest(request);
    if (!parsed) return json(400, { error: 'invalid_request' });

    let ha = this.haSocket();
    if (!ha) {
      await this.waitForHello(RECONNECT_GRACE_MS);
      ha = this.haSocket();
    }
    if (!ha) return json(503, { error: 'home_offline' });
    if (!(await this.state.storage.get<boolean>('voice'))) return json(503, { error: 'voice_unsupported' });
    if (this.voicePending.size >= MAX_STREAMS) return json(503, { error: 'busy' });

    const id = this.allocId();
    const answer = new Promise<VoiceReply>((resolve) => this.voicePending.set(id, resolve));
    try {
      ha.send(JSON.stringify({ t: 'voice', id, platform: parsed.platform, body: parsed.body } satisfies RelayMessage));
    } catch {
      // The socket closed between picking it and sending.
      this.voicePending.delete(id);
      return json(503, { error: 'home_offline' });
    }

    let reply: VoiceReply;
    try {
      reply = await withTimeout(answer, VOICE_TIMEOUT_MS);
    } catch {
      this.voicePending.delete(id);
      return json(504, { error: 'home_timeout' });
    }
    if (TEXT_ENCODER.encode(reply.body).byteLength > MAX_VOICE_REPLY_BYTES) {
      return json(502, { error: 'reply_too_large' });
    }
    return new Response(reply.body, {
      status: reply.status,
      headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
    });
  }

  /** Resolves when Home Assistant next says hello on a new tunnel, or after `ms`, whichever comes first. */
  private waitForHello(ms: number): Promise<void> {
    return new Promise((resolve) => {
      const wake = () => {
        clearTimeout(timer);
        this.helloWaiters.delete(wake);
        resolve();
      };
      const timer = setTimeout(wake, ms);
      this.helloWaiters.add(wake);
    });
  }
}

/** Reads and checks a voice request. Returns null if it is malformed or too large. */
async function readVoiceRequest(request: Request): Promise<{ platform: VoicePlatform; body: string } | null> {
  let parsed: { platform?: unknown; body?: unknown };
  try {
    parsed = (await request.json()) as { platform?: unknown; body?: unknown };
  } catch {
    return null;
  }
  const platform = VOICE_PLATFORMS.find((p) => p === parsed.platform);
  if (!platform || typeof parsed.body !== 'string') return null;
  if (TEXT_ENCODER.encode(parsed.body).byteLength > MAX_VOICE_REQUEST_BYTES) return null;
  return { platform, body: parsed.body };
}

/** One line for `wrangler tail` to find. `bytes` is absent when Cloudflare refused the message itself and didn't say. */
function logTooBig(details: {
  hop: string;
  instance: string;
  stream?: number;
  bytes?: number;
  limit: number;
  reason?: string;
}): void {
  console.warn(JSON.stringify({ event: 'ws_message_too_big', code: WS_CLOSE_TOO_BIG, ...details }));
}

function homeOfflineReply(): VoiceReply {
  return { status: 503, body: JSON.stringify({ error: 'home_offline' }) };
}

function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('timeout')), ms);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}
