import { randomBytes, timingSafeEqual } from 'node:crypto';
import { promises as fs } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { bridgeStatus } from './bridge.js';
import { isActionPath, serveAction } from './control-actions.js';
import { RequestError, serveRead } from './control-reads.js';
import { getStatus } from './connection.js';
import { projectStatus } from './control-api.js';
import { logInfo, logWarn, redact } from './logger.js';
import { inFlightMcpRequests, inFlightToolCalls, runningToolCalls, settlingToolCalls } from './mcp/call-context.js';
import { pluginManager } from './plugins/manager.js';
import { updateStatus } from './update.js';
import { APP_VERSION } from './version.js';
import { closeEventStreams, eventStreamSession, serveEventStream } from './control-stream.js';
import { serveWorkerRead } from './control-workers.js';

/**
 * The remote web listener: an opt-in HTTP endpoint a browser on another device pairs with and
 * then serves the same reads, event streams and actions as the local control API.
 *
 * It is the backend for the remote feature: the app's own renderer is loaded in a plain browser
 * on a phone or laptop, and every `window.api` call it makes is replayed here as one of these
 * routes. The listener and its pairing are the whole trust boundary, so everything about it is
 * built like the control API's own safety story, adapted for a browser caller:
 *
 *   · off unless started, and started only for the remote feature itself
 *   · pairing first: the desktop shows a six-digit one-time code; `POST /remote-web/pair`
 *     exchanges it for a session. The code is single-use, lives for five minutes, tolerates at
 *     most eight wrong tries, and pairing is rate-limited on top
 *   · a paired browser keeps a random 256-bit session in an HttpOnly, SameSite=Strict cookie.
 *     Strict rather than Lax: a page on another site — a rebound or spoofed domain included —
 *     can never carry the cookie, so a stolen-name tab reads nothing
 *   · every state-changing POST must also carry a custom header (`x-cos-remote`), which another
 *     site cannot send cross-origin without a preflight the server never grants
 *   · session tokens live only in memory: a restart forgets them, the phone pairs again, and
 *     nothing secret is ever written to disk — `endpoint.json` holds the port only
 *   · reads are GET only, actions need their own switch and a second rate cap, bodies are capped,
 *     and a slow or unread pairing caller is closed rather than buffered for
 *
 * It owns no fact. Every response is a projection of an existing owner, the same one the local
 * control API serves, so a secret-bearing field can never leak by a new field appearing.
 */

const DIRECTORY = 'remote-web';
const ENDPOINT_FILE = 'endpoint.json';
/** Pairing tries per rolling minute, on top of the per-code attempt budget. */
const PAIR_RATE_LIMIT = 6;
/** Reads per rolling minute: a phone UI polls a few routes a few times a minute. */
const RATE_LIMIT = 240;
/** Actions per rolling minute: a person sends a handful, never a stream. */
const ACTION_RATE_LIMIT = 20;
/** A pairing attempt or an action body is tiny; anything larger is refused before it is read. */
const MAX_BODY_BYTES = 8 * 1024;
/** How long a caller gets to deliver the body it announced. */
let bodyTimeoutMs = 5_000;
/** How long an action may take once it is running; the outbox row is the truth past this. */
let actionDeadlineMs = 20_000;
/** How long in-flight requests get to finish once the listener stops. */
const DRAIN_MS = 2_000;

export function setActionLimitsForTests(limits: { bodyTimeoutMs?: number; deadlineMs?: number }): void {
  bodyTimeoutMs = limits.bodyTimeoutMs ?? 5_000;
  actionDeadlineMs = limits.deadlineMs ?? 20_000;
}

const CODE_LIFETIME_MS = 5 * 60_000;
const CODE_ATTEMPTS = 8;
const SESSION_COOKIE = 'cos_remote';
const SESSION_MAX_AGE_SECONDS = 7 * 24 * 60 * 60;
const MAX_SESSIONS = 8;
/** Actions waiting for their turn, counting the one running. Beyond that, a caller is told to wait. */
const MAX_PENDING_ACTIONS = 4;

interface PairingCode {
  code: string;
  expiresAt: number;
  attemptsLeft: number;
}
interface RemoteSession {
  token: string;
  expiresAt: number;
}

let directory: string | null = null;
let server: http.Server | null = null;
let shutdownRequested = false;
let lifecycle: Promise<void> = Promise.resolve();
let pairing: PairingCode | null = null;
/** Actions may change the outbox, so they need the same second switch the control API has. */
let allowActions = false;
const sessions = new Map<string, RemoteSession>();
const recentPairTries: number[] = [];
const recentRequests: number[] = [];
const recentActions: number[] = [];
/** Actions change the outbox one at a time, in the order they arrived. */
let actionChain: Promise<unknown> = Promise.resolve();
let pendingActions = 0;

export function initRemoteWebPath(userDataDir: string): void {
  directory = path.join(userDataDir, DIRECTORY);
}

/**
 * Arms the one-time pairing code the desktop shows. Called from the UI when the user turns the
 * remote feature on; a second call replaces the code, so a lost screen re-arms in one step.
 */
export function issuePairingCode(now = Date.now()): string {
  const code = String(100000 + Math.floor(Math.random() * 900000));
  pairing = { code, expiresAt: now + CODE_LIFETIME_MS, attemptsLeft: CODE_ATTEMPTS };
  return code;
}

/** Test seam for the second switch: settings wiring chooses it in the app, tests set it directly. */
export function setAllowActionsForTests(value: boolean): void {
  allowActions = value;
}

/** Start and stop run one at a time, in the order they were asked for. */
function enqueue(step: () => Promise<void>): Promise<void> {
  const next = lifecycle.then(step, step);
  lifecycle = next.catch(() => undefined);
  return next;
}

export function startRemoteWeb(): Promise<void> {
  return enqueue(startOnce);
}

export function stopRemoteWeb(): Promise<void> {
  return enqueue(stopOnce);
}

/** Terminal: after the app starts quitting, a late settings save must not reopen the listener. */
export function shutdownRemoteWeb(): Promise<void> {
  shutdownRequested = true;
  return enqueue(stopOnce);
}

export function remoteWebPort(): number | null {
  const address = server?.address();
  return address && typeof address === 'object' ? address.port : null;
}

async function writeEndpoint(port: number): Promise<void> {
  const endpoint = { port, pid: process.pid, appVersion: APP_VERSION, startedAt: new Date().toISOString() };
  const temp = path.join(directory!, `${ENDPOINT_FILE}.${process.pid}.tmp`);
  await fs.mkdir(directory!, { recursive: true });
  // The mode is advisory on Windows, where userData is already private to the user.
  await fs.writeFile(temp, `${JSON.stringify(endpoint, null, 2)}\n`, { mode: 0o600 });
  await fs.rename(temp, path.join(directory!, ENDPOINT_FILE));
}

async function removeEndpoint(): Promise<void> {
  if (!directory) return;
  await fs.rm(path.join(directory, ENDPOINT_FILE), { force: true });
}

async function startOnce(): Promise<void> {
  if (shutdownRequested || server) return;
  if (!directory) throw new Error('The remote web path was not initialised.');
  const onRequest = (req: http.IncomingMessage, res: http.ServerResponse): void => {
    handle(req, res).catch((error: Error) => {
      logWarn(`remote web request failed: ${redact(error.message)}`);
      if (!res.headersSent) reply(res, 500, { error: 'internal_error' });
      else res.destroy();
    });
  };
  const instance = http.createServer(onRequest);
  instance.on('checkContinue', onRequest);
  instance.headersTimeout = 15_000;
  instance.requestTimeout = 30_000;
  await new Promise<void>((resolve, reject) => {
    instance.once('error', reject);
    instance.listen(0, '0.0.0.0', () => {
      instance.off('error', reject);
      resolve();
    });
  });
  const port = (instance.address() as AddressInfo).port;
  try {
    await writeEndpoint(port);
  } catch (error) {
    await drain(instance);
    await removeEndpoint().catch(() => undefined);
    throw error;
  }
  server = instance;
  logInfo(`remote web listening on port ${port}`);
}

async function stopOnce(): Promise<void> {
  const instance = server;
  server = null;
  recentPairTries.length = 0;
  recentRequests.length = 0;
  recentActions.length = 0;
  sessions.clear();
  pairing = null;
  await removeEndpoint();
  if (!instance) return;
  // A stream never finishes on its own; without this the drain would wait out its full grace.
  closeEventStreams('stopped');
  await drain(instance);
  logInfo('remote web stopped');
}

function drain(instance: http.Server): Promise<void> {
  return new Promise((resolve) => {
    const force = setTimeout(() => instance.closeAllConnections(), DRAIN_MS);
    force.unref();
    instance.close(() => {
      clearTimeout(force);
      resolve();
    });
    instance.closeIdleConnections();
  });
}

function reply(res: http.ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(Buffer.byteLength(text)),
    'cache-control': 'no-store',
    ...headers
  });
  res.end(text);
}

function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a, 'utf8');
  const right = Buffer.from(b, 'utf8');
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

function rateLimited(recent: number[], limit: number, now = Date.now()): boolean {
  while (recent.length && now - recent[0]! >= 60_000) recent.shift();
  if (recent.length >= limit) return true;
  recent.push(now);
  return false;
}

function sessionsReaped(now = Date.now()): void {
  for (const [token, session] of sessions) {
    if (session.expiresAt <= now) sessions.delete(token);
  }
}

function sessionFrom(req: http.IncomingMessage): RemoteSession | null {
  const header = req.headers.cookie;
  if (!header) return null;
  sessionsReaped();
  for (const part of header.split(';')) {
    const [name, ...rest] = part.trim().split('=');
    if (name !== SESSION_COOKIE) continue;
    const token = rest.join('=');
    const session = sessions.get(token);
    if (session && session.expiresAt > Date.now()) return session;
    return null;
  }
  return null;
}

/** The declared body, or null when the caller went away. Refuses what it will not read. */
function readBody(req: http.IncomingMessage, res: http.ServerResponse, maxBytes: number): Promise<Buffer | null> {
  const declared = req.headers['content-length'];
  if (req.headers['transfer-encoding'] !== undefined || req.headers['content-encoding'] !== undefined) {
    reply(res, 400, { error: 'invalid_framing' }, { connection: 'close' });
    return Promise.resolve(null);
  }
  if (declared !== undefined && !/^\d{1,6}$/.test(declared)) {
    reply(res, 400, { error: 'invalid_framing' }, { connection: 'close' });
    return Promise.resolve(null);
  }
  const length = declared === undefined ? 0 : Number(declared);
  if (length > maxBytes) {
    reply(res, 413, { error: 'body_too_large' }, { connection: 'close' });
    return Promise.resolve(null);
  }
  if (length > 0 && !/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(req.headers['content-type'] ?? '')) {
    reply(res, 415, { error: 'unsupported_media_type' }, { connection: 'close' });
    return Promise.resolve(null);
  }
  if (length === 0) return Promise.resolve(Buffer.alloc(0));
  if (/(?:^|\W)100-continue(?:$|\W)/i.test(req.headers.expect ?? '')) res.writeContinue();
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    const finish = (value: Buffer | null): void => {
      clearTimeout(timer);
      req.off('data', onData);
      req.off('end', onEnd);
      req.off('error', onGone);
      req.off('aborted', onGone);
      resolve(value);
    };
    const timer = setTimeout(() => {
      reply(res, 408, { error: 'body_timeout' }, { connection: 'close' });
      finish(null);
    }, bodyTimeoutMs);
    const onData = (chunk: Buffer): void => {
      chunks.push(chunk);
    };
    const onEnd = (): void => finish(Buffer.concat(chunks));
    const onGone = (): void => finish(null);
    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onGone);
    req.on('aborted', onGone);
  });
}

/** One answer for every action route, id and body, so a refusal reveals nothing about any of them. */
function refuseActions(res: http.ServerResponse): void {
  reply(res, 403, { error: 'actions_disabled' }, { connection: 'close' });
}

async function handlePairing(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  if (rateLimited(recentPairTries, PAIR_RATE_LIMIT)) {
    return reply(res, 429, { error: 'rate_limited' }, { 'retry-after': '60' });
  }
  const raw = await readBody(req, res, MAX_BODY_BYTES);
  if (raw === null) return;
  let body: { code?: unknown };
  try {
    body = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
  } catch {
    return reply(res, 400, { error: 'invalid_json' });
  }
  const now = Date.now();
  const active = pairing;
  if (!active || typeof body.code !== 'string' || body.code.length !== 6 || !safeEqual(body.code, active.code) || active.expiresAt <= now) {
    if (active && active.attemptsLeft <= 0) {
      logWarn('remote web: pairing code was exhausted and was cleared; arm a new one');
      pairing = null;
    }
    return reply(res, 401, { error: 'invalid_code' });
  }
  active.attemptsLeft -= 1;
  if (active.attemptsLeft <= 0) {
    logWarn('remote web: pairing code used up its attempts; arm a new one');
    pairing = null;
  }
  sessionsReaped(now);
  const token = randomBytes(32).toString('base64url');
  if (sessions.size >= MAX_SESSIONS) {
    // The oldest paired device loses its session to the new one; it simply pairs again.
    const oldest = [...sessions.entries()].sort((a, b) => a[1].expiresAt - b[1].expiresAt)[0];
    if (oldest) sessions.delete(oldest[0]);
  }
  sessions.set(token, { token, expiresAt: now + SESSION_MAX_AGE_SECONDS * 1000 });
  // Single use: the code is spent, whatever attempts it had left.
  pairing = null;
  logInfo('remote web: a device paired');
  reply(res, 200, { ok: true, appVersion: APP_VERSION }, {
    'set-cookie': `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_MAX_AGE_SECONDS}`
  });
}

async function handleAction(req: http.IncomingMessage, res: http.ServerResponse, route: string, url: URL): Promise<void> {
  if (rateLimited(recentActions, ACTION_RATE_LIMIT)) return reply(res, 429, { error: 'rate_limited' }, { 'retry-after': '60' });
  if (url.search !== '') return reply(res, 400, { error: 'invalid_query', detail: 'actions take no query string' });
  const raw = await readBody(req, res, MAX_BODY_BYTES);
  if (raw === null) return;
  let body: unknown;
  if (raw.length > 0) {
    try {
      body = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
    } catch {
      return reply(res, 400, { error: 'invalid_json' });
    }
  }
  try {
    const answer = await runAction(async () => {
      if (!allowActions) return null;
      return serveAction(req.method ?? '', route, body);
    });
    if (answer === null) return refuseActions(res);
    if (answer === undefined) return reply(res, 404, { error: 'not_found' });
    return reply(res, answer.status, answer.body);
  } catch (error) {
    if (error instanceof RequestError) return reply(res, error.status, { error: error.code, ...(error.detail ? { detail: error.detail } : {}) });
    throw error;
  }
}

/**
 * Run one action after the ones ahead of it, and answer if it has not settled by the deadline.
 * A caller answered 504 before its turn came is not run later: it was told nothing happened.
 */
function runAction<T>(work: () => Promise<T>): Promise<T> {
  if (pendingActions >= MAX_PENDING_ACTIONS) throw new RequestError(503, 'busy', 'too many actions are waiting; retry shortly');
  pendingActions += 1;
  let expired = false;
  let started = false;
  const turn = async (): Promise<T> => {
    if (expired) throw new RequestError(504, 'timeout', 'expired before it started');
    started = true;
    return work();
  };
  const run = actionChain.then(turn, turn);
  actionChain = run.then(() => undefined, () => undefined).finally(() => { pendingActions -= 1; });
  let timer: NodeJS.Timeout;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      expired = true;
      reject(new RequestError(504, 'timeout', started
        ? 'the action may still complete; check GET /v1/inputs before repeating it'
        : 'the action did not start and will not run; it is safe to send again'));
    }, actionDeadlineMs);
  });
  run.catch((error: Error) => { if (expired && started) logWarn('remote web: an action that timed out then failed: ' + redact(error.message)); });
  return Promise.race([run, deadline]).finally(() => clearTimeout(timer));
}

async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  const target = req.url ?? '/';
  let url: URL;
  try {
    if (!/^\/[^\\]*$/.test(target) || target.startsWith('//')) throw new Error('target');
    url = new URL(target, 'http://127.0.0.1');
  } catch {
    return reply(res, 400, { error: 'invalid_target' });
  }
  const route = url.pathname;

  if (route === '/remote-web/health' && req.method === 'GET') {
    // Unauthenticated on purpose: the phone checks the address it typed before asking for a code.
    return reply(res, 200, { ok: true, appVersion: APP_VERSION });
  }
  if (route === '/remote-web/pair' && req.method === 'POST') {
    return handlePairing(req, res);
  }

  const session = sessionFrom(req);
  if (!session) return reply(res, 401, { error: 'unauthorized' });
  if (rateLimited(recentRequests, RATE_LIMIT)) return reply(res, 429, { error: 'rate_limited' });

  if (req.method === 'POST' && isActionPath(route)) {
    // Another site can fire a form POST cross-origin with a Strict cookie absent, but a custom
    // header is impossible without a preflight this server never grants. Charge the check first.
    if (req.headers['x-cos-remote'] !== '1') {
      return reply(res, 403, { error: 'csrf_refused' }, { connection: 'close' });
    }
    if (!allowActions) return refuseActions(res);
    return handleAction(req, res, route, url);
  }
  if (req.method !== 'GET') {
    const allow = route === '/v1/inputs' ? 'GET, POST' : isActionPath(route) ? 'POST' : 'GET';
    return reply(res, 405, { error: 'method_not_allowed' }, { allow });
  }
  if (Number(req.headers['content-length'] ?? 0) > 0 || req.headers['transfer-encoding'] !== undefined) {
    req.resume();
    return reply(res, 413, { error: 'body_not_allowed' });
  }

  const streamed = eventStreamSession(route);
  if (streamed) {
    try {
      return await serveEventStream(req, res, streamed, url.searchParams);
    } catch (error) {
      if (error instanceof RequestError && !res.headersSent) return reply(res, error.status, { error: error.code, ...(error.detail ? { detail: error.detail } : {}) });
      throw error;
    }
  }

  if (route === '/v1/health') return reply(res, 200, { ok: true, appVersion: APP_VERSION });
  try {
    const body = await read(route, url.searchParams);
    if (body !== undefined) return reply(res, 200, body);
  } catch (error) {
    if (error instanceof RequestError) return reply(res, error.status, { error: error.code, ...(error.detail ? { detail: error.detail } : {}) });
    throw error;
  }
  return reply(res, 404, { error: 'not_found' });
}

async function read(route: string, params: URLSearchParams): Promise<unknown> {
  const workers = await serveWorkerRead(route, params);
  if (workers !== undefined) return workers;
  if (route !== '/v1/status') return serveRead(route, params);
  return projectStatus({
    connection: getStatus(),
    bridge: await bridgeStatus(),
    plugins: pluginManager.snapshot(),
    update: updateStatus(),
    toolCalls: {
      running: runningToolCalls(null),
      settling: settlingToolCalls(null),
      inFlight: inFlightToolCalls(null),
      inFlightMcpRequests: inFlightMcpRequests()
    }
  });
}
