/**
 * The remote web listener over real loopback HTTP: who may pair, who may call it after
 * pairing, and that a saved session survives an app restart but never the switch going off.
 *
 * Fail-first: on `main` these fail at the import, because `src/main/remote-web/` does not
 * exist there.
 */

import http from 'node:http';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { REMOTE_WEB_SESSION_COOKIE } from '../src/shared/remote-web.js';
import { makeTempDir, removeTempDir } from './helpers.js';

vi.mock('electron', () => ({
  app: { on: vi.fn(), getPath: () => '', getVersion: vi.fn(() => '0.0.0'), getAppPath: () => process.cwd(), isPackaged: false },
  safeStorage: {
    isAsyncEncryptionAvailable: vi.fn(async () => true),
    getSelectedStorageBackend: vi.fn(() => 'gnome_libsecret'),
    encryptStringAsync: vi.fn(async (value: string) => Buffer.from(value, 'utf8')),
    decryptStringAsync: vi.fn(async (buffer: Buffer) => ({ result: buffer.toString('utf8'), shouldReEncrypt: false }))
  },
  BrowserWindow: class {},
  clipboard: { readText: () => '', writeText: () => undefined },
  shell: { openExternal: vi.fn(async () => undefined), openPath: vi.fn(async () => '') },
  nativeTheme: { themeSource: 'system' }
}));

const { initConfigPath, loadConfig, saveConfig, defaultConfig } = await import('../src/main/config.js');
const remoteWeb = await import('../src/main/remote-web/server.js');

let dir: string;

beforeAll(async () => {
  dir = await makeTempDir('clf-remote-web-');
  initConfigPath(dir);
  remoteWeb.initRemoteWebPath(dir);
  await setEnabled(true);
});

afterEach(async () => {
  await remoteWeb.stopRemoteWeb();
});

afterAll(async () => {
  await remoteWeb.shutdownRemoteWeb();
  await removeTempDir(dir);
});

async function setEnabled(enabled: boolean): Promise<void> {
  await saveConfig({ ...defaultConfig(), remoteWeb: { enabled } });
  await loadConfig();
}

async function readPairing(): Promise<{ code: string; port: number; expiresAt: string }> {
  return JSON.parse(await fs.readFile(path.join(dir, 'remote-web', 'pairing.json'), 'utf8'));
}

function sessionCookieFrom(headers: http.IncomingHttpHeaders): string {
  const values = headers['set-cookie'] ?? [];
  const found = values.find(row => row.startsWith(`${REMOTE_WEB_SESSION_COOKIE}=`));
  expect(found, 'pairing answers with a session cookie').toBeTruthy();
  return found!.split(';')[0]!;
}

function request(
  port: number,
  route: string,
  options: { method?: string; headers?: Record<string, string>; body?: string } = {}
): Promise<{ status: number; body: any; headers: http.IncomingHttpHeaders }> {
  return new Promise((resolve, reject) => {
    const headers = { ...options.headers };
    // Node would fall back to chunked framing, which the listener refuses like any real caller it should.
    // An explicit content-length from the test stays: the 413 case declares a size and sends less.
    if (options.body !== undefined && headers['content-length'] === undefined) {
      headers['content-length'] = String(Buffer.byteLength(options.body));
    }
    const req = http.request({ hostname: '127.0.0.1', port, path: route, method: options.method ?? 'GET', headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let body: unknown = text;
        try { body = text ? JSON.parse(text) : null; } catch { /* keep text */ }
        resolve({ status: res.statusCode ?? 0, body, headers: res.headers });
      });
    });
    req.on('error', reject);
    if (options.body !== undefined) req.write(options.body);
    req.end();
  });
}

async function pair(): Promise<{ cookie: string; port: number }> {
  const { port, code } = await readPairing();
  const answer = await request(port, '/pair', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code }) });
  expect(answer.status).toBe(200);
  return { cookie: sessionCookieFrom(answer.headers), port };
}

async function freshCode(): Promise<string> {
  return (await remoteWeb.regeneratePairingCode()).code;
}

describe('remote web listener', () => {
  it('publishes a one-time pairing code only while running, and a fresh one on restart', async () => {
    await remoteWeb.startRemoteWeb();
    const first = await readPairing();
    expect(first.code).toMatch(/^\d{6}$/);
    expect(first.port).toBe(remoteWeb.remoteWebPort());
    expect(first.expiresAt > new Date().toISOString()).toBe(true);

    await remoteWeb.stopRemoteWeb();
    expect(remoteWeb.remoteWebPort()).toBeNull();
    await expect(fs.access(path.join(dir, 'remote-web', 'pairing.json'))).rejects.toThrow();
    await expect(request(first.port, '/v1/health')).rejects.toThrow();

    await remoteWeb.startRemoteWeb();
    const second = await readPairing();
    expect(second.code).not.toBe(first.code);
  });

  it('refuses to start while the setting is off, and never leaves a listener behind', async () => {
    await setEnabled(false);
    await expect(remoteWeb.startRemoteWeb()).rejects.toThrow(/switched off/);
    expect(remoteWeb.remoteWebPort()).toBeNull();
    await setEnabled(true);
    await remoteWeb.startRemoteWeb();
    expect(remoteWeb.remoteWebPort()).not.toBeNull();
  });

  it('pairs a device with the one-time code, and refuses that code the second time', async () => {
    await remoteWeb.startRemoteWeb();
    const { port, code } = await readPairing();

    const wrong = await request(port, '/pair', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code: '000000' === code ? '111111' : '000000' }) });
    expect(wrong.status).toBe(401);
    expect(wrong.headers['set-cookie']).toBeUndefined();

    const good = await request(port, '/pair', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code }) });
    expect(good.status).toBe(200);
    expect(good.body).toMatchObject({ ok: true });
    const rawCookie = good.headers['set-cookie']?.[0] ?? '';
    expect(rawCookie).toContain('HttpOnly');
    expect(rawCookie).toContain('SameSite=Strict');
    const cookie = sessionCookieFrom(good.headers);

    const again = await request(port, '/pair', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code }) });
    expect(again.status).toBe(401);

    const health = await request(port, '/v1/health', { headers: { cookie } });
    expect(health.status).toBe(200);
    expect(health.body).toMatchObject({ ok: true, sessions: 1, pairingActive: false });
  });

  it('refuses pairing and health from another origin or a rebinding host', async () => {
    await remoteWeb.startRemoteWeb();
    const { port, code } = await readPairing();

    const fromPage = await request(port, '/pair', {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'https://chatgpt.com' },
      body: JSON.stringify({ code })
    });
    expect(fromPage.status).toBe(403);
    expect(fromPage.headers['access-control-allow-origin']).toBeUndefined();

    const rebinding = await request(port, '/v1/health', { headers: { host: 'attacker.example' } });
    expect(rebinding.status).toBe(403);
    const wrongPort = await request(port, '/v1/health', { headers: { host: `127.0.0.1:${port + 1}` } });
    expect(wrongPort.status).toBe(403);
  });

  it('expires the code after its window and answers every failure the same', async () => {
    remoteWeb.setRemoteWebLimitsForTests({ pairingTtlMs: 30 });
    await remoteWeb.startRemoteWeb();
    const { port, code } = await readPairing();
    // Long wait: the code window must actually pass, and 150 ms is far under a second.
    await new Promise(resolve => setTimeout(resolve, 150));
    const late = await request(port, '/pair', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code }) });
    expect(late.status).toBe(401);
    expect(late.body).toEqual((await request(port, '/pair', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code: '999999' }) })).body);
    remoteWeb.setRemoteWebLimitsForTests({});
  });

  it('rate limits pairing attempts per address', async () => {
    await remoteWeb.startRemoteWeb();
    const { port } = await readPairing();
    for (let at = 0; at < 5; at++) {
      const attempt = await request(port, '/pair', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code: '999999' }) });
      expect(attempt.status).toBe(401);
    }
    const sixth = await request(port, '/pair', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code: '999999' }) });
    expect(sixth.status).toBe(429);
    // Even the real code is refused now: the budget is spent, not the code.
    const { code } = await readPairing();
    const held = await request(port, '/pair', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code }) });
    expect(held.status).toBe(429);
  });

  it('reads pairing bodies carefully: framing, size and type', async () => {
    await remoteWeb.startRemoteWeb();
    const { port } = await readPairing();
    expect((await request(port, '/pair', { method: 'POST', headers: { 'content-type': 'application/json' }, body: 'not json' })).status).toBe(400);
    expect((await request(port, '/pair', { method: 'POST', headers: { 'content-type': 'text/plain' }, body: '{"code":"123456"}' })).status).toBe(415);
    expect((await request(port, '/pair', { method: 'POST', headers: { 'content-type': 'application/json', 'content-length': String(8 * 1024) }, body: 'x' })).status).toBe(413);
    expect((await request(port, '/pair', { method: 'GET' })).status).toBe(405);
    expect((await request(port, '/pair', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"code":"12345"}' })).status).toBe(401);
  });

  it('keeps a session across an app restart, expires it after its window, and accepts a signed-out device no more', async () => {
    remoteWeb.setRemoteWebLimitsForTests({ sessionTtlMs: 80 });
    await remoteWeb.startRemoteWeb();
    const { cookie } = await pair();

    // An app restart (shutdown, not the switch) keeps sessions.
    await remoteWeb.shutdownRemoteWeb();
    expect(remoteWeb.remoteWebPort()).toBeNull();
    remoteWeb.resetShutdownForTests();
    await setEnabled(true);
    await remoteWeb.startRemoteWeb();
    const nextPort = remoteWeb.remoteWebPort()!;
    const alive = await request(nextPort, '/v1/health', { headers: { cookie } });
    expect(alive.status).toBe(200);
    expect(alive.body.sessions).toBe(1);

    const revoked = await request(nextPort, '/v1/session/revoke', { method: 'POST', headers: { cookie } });
    expect(revoked.status).toBe(200);
    expect(revoked.headers['set-cookie']?.[0]).toContain('Max-Age=0');
    expect((await request(nextPort, '/v1/health', { headers: { cookie } })).status).toBe(401);

    const short = await pair();
    // Long wait: the session window must actually pass, and 150 ms is far under a second.
    await new Promise(resolve => setTimeout(resolve, 150));
    expect((await request(short.port, '/v1/health', { headers: { cookie: short.cookie } })).status).toBe(401);
    remoteWeb.setRemoteWebLimitsForTests({});
  });

  it('signs every device out when the switch goes off, but the sessions file is private and bounded', async () => {
    await remoteWeb.startRemoteWeb();
    const first = await pair();
    await remoteWeb.regeneratePairingCode();
    const second = await pair();
    expect(first.cookie).not.toBe(second.cookie);

    const stored = await fs.readFile(path.join(dir, 'remote-web', 'sessions.json'), 'utf8');
    const rows = JSON.parse(stored) as Array<{ hash: string }>;
    expect(rows).toHaveLength(2);
    for (const row of rows) {
      expect(row.hash).toMatch(/^[A-Za-z0-9_-]{43}$/);
      // Only the hash is stored: the token itself never lands on disk.
      expect(stored.includes(first.cookie.split('=')[1]!)).toBe(false);
    }

    await remoteWeb.stopRemoteWeb();
    await expect(fs.access(path.join(dir, 'remote-web', 'sessions.json'))).rejects.toThrow();
    await remoteWeb.startRemoteWeb();
    expect((await request(remoteWeb.remoteWebPort()!, '/v1/health', { headers: { cookie: first.cookie } })).status).toBe(401);
    expect((await request(remoteWeb.remoteWebPort()!, '/v1/health', { headers: { cookie: second.cookie } })).status).toBe(401);
  });

  it('caps live sessions at ten, dropping the oldest', async () => {
    await remoteWeb.startRemoteWeb();
    const cookies: string[] = [];
    for (let at = 0; at < 11; at++) {
      await freshCode();
      cookies.push((await pair()).cookie);
    }
    const stored = JSON.parse(await fs.readFile(path.join(dir, 'remote-web', 'sessions.json'), 'utf8')) as unknown[];
    expect(stored).toHaveLength(10);
    // The oldest session was evicted; the newest still works.
    expect((await request(remoteWeb.remoteWebPort()!, '/v1/health', { headers: { cookie: cookies[0]! } })).status).toBe(401);
    expect((await request(remoteWeb.remoteWebPort()!, '/v1/health', { headers: { cookie: cookies[10]! } })).status).toBe(200);
  });

  it('repairs a damaged sessions file instead of refusing to start', async () => {
    await fs.mkdir(path.join(dir, 'remote-web'), { recursive: true });
    await fs.writeFile(path.join(dir, 'remote-web', 'sessions.json'), '{ this is not json', 'utf8');
    await remoteWeb.startRemoteWeb();
    expect(remoteWeb.remoteWebPort()).not.toBeNull();
    expect((await request(remoteWeb.remoteWebPort()!, '/v1/health', { headers: { cookie: `${REMOTE_WEB_SESSION_COOKIE}=anything` } })).status).toBe(401);
  });

  it('answers unknown routes with 404 and unknown methods with 405, behind the session check', async () => {
    await remoteWeb.startRemoteWeb();
    const { cookie, port } = await pair();
    expect((await request(port, '/v1/nothing', { headers: { cookie } })).status).toBe(404);
    expect((await request(port, '/', { headers: { cookie } })).status).toBe(404);
    expect((await request(port, '/v1/health', { method: 'POST', headers: { cookie, 'content-type': 'application/json' }, body: '{}' })).status).toBe(405);
    // A wrong method is answered like the control API answers one: 405 before any auth, since
    // every route this listener serves is public knowledge.
    expect((await request(port, '/v1/health', { method: 'POST' })).status).toBe(405);
    // A dot-dot spelling normalizes to the same route, and that is fine: every route past
    // /pair is behind the session check, so no spelling of a path skips authentication.
    expect((await request(port, '/%2e%2e/v1/health', { headers: { cookie } })).status).toBe(200);
    expect((await request(port, '/%2e%2e/v1/health', {})).status).toBe(401);
    expect((await request(port, '/v1/health?', { headers: { cookie } })).status).toBe(200);
  });
});
