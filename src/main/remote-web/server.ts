import { createHash, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import { promises as fs } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import {
  REMOTE_WEB_PROTOCOL,
  REMOTE_WEB_SESSION_COOKIE,
  type RemoteWebHealth,
  type RemoteWebPairing
} from '../../shared/remote-web.js';
import { getConfig } from '../config.js';
import { logInfo, logWarn, redact } from '../logger.js';
import { APP_VERSION } from '../version.js';

/**
 * The remote web listener: an opt-in HTTP server that lets the person open this app's own
 * interface from a paired browser on another device. The interface itself is served here in
 * a later change; this module owns who is allowed in.
 *
 * What keeps it safe:
 *   · off unless the user turns it on (`remoteWeb.enabled`), and 127.0.0.1 only — reaching it
 *     from another device needs a tunnel the user starts (the same one the connectors use),
 *     which arrives with the interface change
 *   · pairing: a six-digit one-time code the app shows, valid ten minutes, refused once used
 *     or once the listener restarts, five wrong attempts per minute per address
 *   · pairing answers with a session token in an HttpOnly, SameSite=Strict cookie; only the
 *     SHA-256 hash of the token is stored, in `userData/remote-web/sessions.json`, so the
 *     file alone can never be used to come back in
 *   · at most ten live sessions, each thirty days old at most; turning the switch off deletes
 *     every session at once, and quitting the app keeps them for the next start
 *   · any request whose Origin is not this listener's own is refused, and the Host must be
 *     this listener's own loopback address (no DNS rebinding)
 *   · reads and writes are rate-capped, bodies are small JSON only, and every refusal is
 *     logged with the reason so a diagnostics report can answer "why couldn't the phone pair"
 */

const DIRECTORY = 'remote-web';
const SESSIONS_FILE = 'sessions.json';
const PAIRING_FILE = 'pairing.json';
/** A paired device stays signed in for thirty days, then pairs again. */
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
/** A household has a phone and a tablet; ten leaves room and still bounds the file. */
const MAX_SESSIONS = 10;
/** The code a person has to read and type before the tea gets cold. */
const PAIRING_TTL_MS = 10 * 60 * 1000;
/** Wrong attempts per rolling minute per address: a phone types three digits a second at most. */
const PAIR_ATTEMPTS_PER_MINUTE = 5;
/** Total requests per rolling minute: one browser polling a handful of routes. */
const REQUEST_RATE_LIMIT = 300;
/** A pairing message is one six-digit code; 4 KB is generous. */
const MAX_BODY_BYTES = 4 * 1024;
/** How long in-flight requests get to finish once the listener stops. */
const DRAIN_MS = 2_000;

let pairingTtlMs = PAIRING_TTL_MS;
let sessionTtlMs = SESSION_TTL_MS;

/** Test seam: the real windows are far longer than a test could wait out. */
export function setRemoteWebLimitsForTests(limits: { pairingTtlMs?: number; sessionTtlMs?: number }): void {
  pairingTtlMs = limits.pairingTtlMs ?? PAIRING_TTL_MS;
  sessionTtlMs = limits.sessionTtlMs ?? SESSION_TTL_MS;
}

/** Test seam: a fresh app process has not shut anything down, so the listener can start again. */
export function resetShutdownForTests(): void {
  shutdownRequested = false;
}

interface StoredSession {
  /** SHA-256 of the cookie token, base64url. The token itself is never written down. */
  hash: string;
  createdAt: string;
  expiresAt: string;
}

let directory: string | null = null;
let server: http.Server | null = null;
let shutdownRequested = false;
let lifecycle: Promise<void> = Promise.resolve();
let pairing: { code: string; expiresAt: number } | null = null;
let sessions: StoredSession[] = [];
const recentRequests: number[] = [];
const recentPairAttempts = new Map<string, number[]>();

export function initRemoteWebPath(userDataDir: string): void {
  directory = path.join(userDataDir, DIRECTORY);
}

/** Start and stop run one at a time, in the order they were asked for. */
function enqueue<T>(step: () => Promise<T>): Promise<T> {
  const next = lifecycle.then(step, step);
  lifecycle = next.then(() => undefined, () => undefined);
  return next;
}

export function startRemoteWeb(): Promise<void> {
  return enqueue(startOnce);
}

/** The switch going off: stops serving and revokes every paired device at once. */
export function stopRemoteWeb(): Promise<void> {
  return enqueue(stopOnce);
}

/** Terminal: after the app starts quitting, a late settings save must not reopen the listener. */
export function shutdownRemoteWeb(): Promise<void> {
  shutdownRequested = true;
  return enqueue(shutdownOnce);
}

export function remoteWebPort(): number | null {
  const address = server?.address();
  return address && typeof address === 'object' ? address.port : null;
}

/** A fresh one-time code, replacing any code still waiting. Used at start and by Settings. */
export function regeneratePairingCode(): Promise<RemoteWebPairing> {
  return enqueue(async () => {
    if (!server) throw new Error('The remote web listener is not running.');
    return issuePairing();
  });
}

function newPairing(): { code: string; expiresAt: number } {
  return { code: String(randomInt(0, 1_000_000)).padStart(6, '0'), expiresAt: Date.now() + pairingTtlMs };
}

async function issuePairing(): Promise<RemoteWebPairing> {
  const port = (server!.address() as AddressInfo).port;
  pairing = newPairing();
  const record: RemoteWebPairing = {
    protocol: REMOTE_WEB_PROTOCOL,
    port,
    code: pairing.code,
    expiresAt: new Date(pairing.expiresAt).toISOString(),
    appVersion: APP_VERSION
  };
  await writePrivate(PAIRING_FILE, `${JSON.stringify(record, null, 2)}\n`);
  logInfo(`remote web: a pairing code is waiting, valid until ${record.expiresAt}`);
  return record;
}

async function writePrivate(name: string, content: string): Promise<void> {
  const target = path.join(directory!, name);
  const temp = `${target}.${process.pid}.tmp`;
  await fs.mkdir(directory!, { recursive: true });
  // The mode is advisory on Windows, where userData is already private to the user.
  await fs.writeFile(temp, content, { mode: 0o600 });
  await fs.rename(temp, target);
}

async function loadSessions(): Promise<StoredSession[]> {
  try {
    const raw: unknown = JSON.parse(await fs.readFile(path.join(directory!, SESSIONS_FILE), 'utf8'));
    if (!Array.isArray(raw)) throw new Error('not a list');
    const now = Date.now();
    const read = raw
      .filter((row): row is StoredSession =>
        !!row && typeof row === 'object' && typeof (row as StoredSession).hash === 'string'
          && typeof (row as StoredSession).expiresAt === 'string' && Number.isFinite(Date.parse((row as StoredSession).expiresAt)))
      .map(row => ({ hash: row.hash, createdAt: row.createdAt ?? '', expiresAt: row.expiresAt }))
      .filter(row => Date.parse(row.expiresAt) > now)
      .slice(0, MAX_SESSIONS);
    if (read.length !== raw.length) logWarn(`remote web: kept ${read.length} of ${raw.length} saved sessions; the rest were damaged or expired`);
    return read;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
      // Damaged sessions are dropped, not fatal: pairing again costs one code, and the file
      // must never be a reason the switch cannot turn on.
      logWarn(`remote web: the saved sessions were unreadable and are dropped: ${redact((error as Error).message)}`);
    }
    return [];
  }
}

async function saveSessions(): Promise<void> {
  if (!directory) return;
  if (sessions.length === 0) {
    await fs.rm(path.join(directory, SESSIONS_FILE), { force: true });
    return;
  }
  await writePrivate(SESSIONS_FILE, `${JSON.stringify(sessions, null, 2)}\n`);
}

async function startOnce(): Promise<void> {
  if (shutdownRequested || server) return;
  if (!directory) throw new Error('The remote web path was not initialised.');
  if (getConfig().remoteWeb.enabled !== true) {
    // Defence in depth beside the settings wiring: a listener without the switch is a bug.
    throw new Error('The remote web listener is switched off in settings.');
  }
  sessions = await loadSessions();
  const instance = http.createServer((req, res) => {
    handle(req, res).catch((error: Error) => {
      logWarn(`remote web request failed: ${redact(error.message)}`);
      if (!res.headersSent) reply(res, 500, { error: 'internal_error' });
      else res.destroy();
    });
  });
  instance.headersTimeout = 15_000;
  instance.requestTimeout = 30_000;
  await new Promise<void>((resolve, reject) => {
    instance.once('error', reject);
    instance.listen(0, '127.0.0.1', () => {
      instance.off('error', reject);
      resolve();
    });
  });
  server = instance;
  await issuePairing();
  logInfo(`remote web listening on 127.0.0.1:${remoteWebPort()} with ${sessions.length} saved session(s)`);
}

async function stopOnce(): Promise<void> {
  const instance = server;
  server = null;
  pairing = null;
  recentRequests.length = 0;
  recentPairAttempts.clear();
  if (directory) await fs.rm(path.join(directory, PAIRING_FILE), { force: true });
  if (!instance) return;
  // The pairing code dies with the listener; sessions die with the switch, not with the app.
  sessions = [];
  await saveSessions();
  await drain(instance);
  logInfo('remote web stopped; every paired device is signed out');
}

async function shutdownOnce(): Promise<void> {
  const instance = server;
  server = null;
  pairing = null;
  if (directory) await fs.rm(path.join(directory, PAIRING_FILE), { force: true });
  // Quitting keeps sessions: the next start serves the same devices without a new code.
  if (!instance) return;
  await drain(instance);
  logInfo('remote web listener closed; sessions kept for the next start');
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

function tokenHash(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('base64url');
}

function selfOrigin(port: number): string[] {
  return [`http://127.0.0.1:${port}`, `http://localhost:${port}`];
}

function rateLimited(now = Date.now()): boolean {
  while (recentRequests.length && now - recentRequests[0]! >= 60_000) recentRequests.shift();
  if (recentRequests.length >= REQUEST_RATE_LIMIT) return true;
  recentRequests.push(now);
  return false;
}

function pairAttemptExhausted(address: string, now = Date.now()): boolean {
  const recent = recentPairAttempts.get(address) ?? [];
  while (recent.length && now - recent[0]! >= 60_000) recent.shift();
  if (recent.length >= PAIR_ATTEMPTS_PER_MINUTE) return true;
  return false;
}

/** Only a refused attempt spends the budget, so a person retyping a digit is never locked out. */
function recordFailedPairAttempt(address: string, now = Date.now()): void {
  const recent = recentPairAttempts.get(address) ?? [];
  while (recent.length && now - recent[0]! >= 60_000) recent.shift();
  recent.push(now);
  recentPairAttempts.set(address, recent);
}

function sessionCookie(token: string, maxAgeSeconds: number): string {
  return `${REMOTE_WEB_SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSeconds}`;
}

function clearedCookie(): string {
  return `${REMOTE_WEB_SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`;
}

function readSessionToken(req: http.IncomingMessage): string | null {
  const header = req.headers.cookie;
  if (!header) return null;
  for (const part of header.split(';')) {
    const [name, ...rest] = part.trim().split('=');
    if (name === REMOTE_WEB_SESSION_COOKIE && rest.length > 0) return rest.join('=');
  }
  return null;
}

function sessionFor(token: string | null): StoredSession | null {
  if (!token) return null;
  const hash = tokenHash(token);
  const found = sessions.find(row => row.hash === hash) ?? null;
  if (!found) return null;
  if (Date.parse(found.expiresAt) <= Date.now()) {
    sessions = sessions.filter(row => row !== found);
    void saveSessions().catch(() => undefined);
    return null;
  }
  return found;
}

function readBody(req: http.IncomingMessage, res: http.ServerResponse): Promise<Buffer | null> {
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
  if (length > MAX_BODY_BYTES) {
    reply(res, 413, { error: 'body_too_large' }, { connection: 'close' });
    return Promise.resolve(null);
  }
  if (length > 0 && !/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(req.headers['content-type'] ?? '')) {
    reply(res, 415, { error: 'unsupported_media_type' }, { connection: 'close' });
    return Promise.resolve(null);
  }
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    const finish = (value: Buffer | null): void => {
      req.off('data', onData);
      req.off('end', onEnd);
      req.off('error', onGone);
      req.off('aborted', onGone);
      resolve(value);
    };
    const onData = (chunk: Buffer): void => { chunks.push(chunk); };
    const onEnd = (): void => finish(Buffer.concat(chunks));
    const onGone = (): void => finish(null);
    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onGone);
    req.on('aborted', onGone);
  });
}

async function handlePair(req: http.IncomingMessage, res: http.ServerResponse, address: string): Promise<void> {
  if (pairAttemptExhausted(address)) {
    logWarn(`remote web: pairing refused for ${redact(address)}: too many wrong attempts in a minute`);
    return reply(res, 429, { error: 'rate_limited' }, { 'retry-after': '60' });
  }
  const raw = await readBody(req, res);
  if (raw === null) return;
  let body: { code?: unknown };
  try {
    body = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw)) as { code?: unknown };
  } catch {
    return reply(res, 400, { error: 'invalid_json' });
  }
  const given = typeof body.code === 'string' ? body.code.trim() : '';
  const waiting = pairing;
  const valid = waiting !== null && Date.now() < waiting.expiresAt
    && /^\d{6}$/.test(given) && safeEqual(given, waiting.code);
  if (!valid) {
    recordFailedPairAttempt(address);
    logWarn(`remote web: pairing refused for ${redact(address)}: ${pairing === null ? 'no code is waiting' : 'wrong or expired code'}`);
    // One answer for every failure shape, so an address cannot tell a wrong code from an expired one.
    return reply(res, 401, { error: 'invalid_code' });
  }
  pairing = null;
  await fs.rm(path.join(directory!, PAIRING_FILE), { force: true });
  const token = randomBytes(32).toString('base64url');
  sessions = [
    ...sessions.slice(Math.max(0, sessions.length - (MAX_SESSIONS - 1))),
    { hash: tokenHash(token), createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + sessionTtlMs).toISOString() }
  ];
  await saveSessions();
  logInfo(`remote web: a device paired from ${redact(address)}; ${sessions.length} live session(s)`);
  return reply(res, 200, { ok: true, protocol: REMOTE_WEB_PROTOCOL }, { 'set-cookie': sessionCookie(token, Math.floor(sessionTtlMs / 1000)) });
}

async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  const port = (server?.address() as AddressInfo | null)?.port;
  if (!port) return reply(res, 503, { error: 'stopped' });
  const host = req.headers.host;
  if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}`) {
    return reply(res, 403, { error: 'host_forbidden' });
  }
  // The pairing page this listener will one day serve lives on the same origin, so its own
  // fetches carry it; anything else is a web page reaching across, and is refused before auth.
  const origin = req.headers.origin;
  if (origin !== undefined && !selfOrigin(port).includes(origin)) {
    return reply(res, 403, { error: 'origin_forbidden' });
  }
  if (rateLimited()) return reply(res, 429, { error: 'rate_limited' });
  // A target that is not plain origin-form is refused before it is parsed, so no spelling of
  // a path can reach a route the checks below would treat differently.
  const target = req.url ?? '/';
  let url: URL;
  try {
    if (!/^\/[^\\]*$/.test(target) || target.startsWith('//')) throw new Error('target');
    url = new URL(target, 'http://127.0.0.1');
  } catch {
    return reply(res, 400, { error: 'invalid_target' });
  }
  const route = url.pathname;
  if (route === '/pair') {
    if (req.method !== 'POST') return reply(res, 405, { error: 'method_not_allowed' }, { allow: 'POST' });
    return handlePair(req, res, req.socket.remoteAddress ?? 'unknown');
  }
  const session = sessionFor(readSessionToken(req));
  if (route === '/v1/health') {
    if (req.method !== 'GET') return reply(res, 405, { error: 'method_not_allowed' }, { allow: 'GET' });
    if (!session) return reply(res, 401, { error: 'unauthorized' });
    const body: RemoteWebHealth = {
      ok: true,
      protocol: REMOTE_WEB_PROTOCOL,
      appVersion: APP_VERSION,
      sessions: sessions.length,
      pairingActive: pairing !== null && Date.now() < pairing.expiresAt
    };
    return reply(res, 200, body);
  }
  if (route === '/v1/session/revoke') {
    if (req.method !== 'POST') return reply(res, 405, { error: 'method_not_allowed' }, { allow: 'POST' });
    if (!session) return reply(res, 401, { error: 'unauthorized' });
    sessions = sessions.filter(row => row !== session);
    await saveSessions();
    logInfo(`remote web: a device signed itself out; ${sessions.length} live session(s)`);
    return reply(res, 200, { ok: true }, { 'set-cookie': clearedCookie() });
  }
  return reply(res, 404, { error: 'not_found' });
}
