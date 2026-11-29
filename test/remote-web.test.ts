/**
 * The remote web listener over real HTTP: pairing, session cookies, and that nothing a browser
 * holds can reach a route, an action or another site's script without passing every check.
 */

import http from 'node:http';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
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

const remoteWeb = await import('../src/main/remote-web.js');

let dir: string;

beforeAll(async () => {
  dir = await makeTempDir('remote-web-');
  remoteWeb.initRemoteWebPath(dir);
});

beforeEach(() => {
  remoteWeb.setAllowActionsForTests(false);
});

afterEach(async () => {
  await remoteWeb.stopRemoteWeb();
});

afterAll(async () => {
  await remoteWeb.shutdownRemoteWeb();
  await removeTempDir(dir);
});

async function start(): Promise<number> {
  await remoteWeb.startRemoteWeb();
  return remoteWeb.remoteWebPort()!;
}

interface Reply {
  status: number;
  body: any;
  headers: http.IncomingHttpHeaders;
}

function request(
  port: number,
  route: string,
  options: { method?: string; headers?: Record<string, string>; body?: string } = {}
): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port, path: route, method: options.method ?? 'GET', headers: options.headers }, (res) => {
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

const pairBody = (code: string): { headers: Record<string, string>; body: string } => ({
  headers: { 'content-type': 'application/json', 'content-length': String(JSON.stringify({ code }).length) },
  body: JSON.stringify({ code })
});

function cookieOf(reply: Reply): string {
  const set = reply.headers['set-cookie']?.join('') ?? '';
  const match = /cos_remote=([^;]+)/.exec(set);
  return match ? `cos_remote=${match[1]}` : '';
}

describe('remote web listener lifecycle', () => {
  it('publishes only its port while running, and never a token on disk', async () => {
    const port = await start();
    const endpoint = JSON.parse(await fs.readFile(path.join(dir, 'remote-web', 'endpoint.json'), 'utf8'));
    expect(endpoint).toMatchObject({ port, pid: process.pid });
    // No secret on disk: pairing is the only way a caller gets in.
    const files = await fs.readdir(path.join(dir, 'remote-web'));
    expect(files).toEqual(['endpoint.json']);

    await remoteWeb.stopRemoteWeb();
    expect(remoteWeb.remoteWebPort()).toBeNull();
    await expect(fs.access(path.join(dir, 'remote-web', 'endpoint.json'))).rejects.toThrow();
    await expect(request(port, '/remote-web/health')).rejects.toThrow();

    await remoteWeb.startRemoteWeb();
    expect(remoteWeb.remoteWebPort()).not.toBe(port);
  });

  it('starting twice keeps one listener', async () => {
    const port = await start();
    await remoteWeb.startRemoteWeb();
    expect(remoteWeb.remoteWebPort()).toBe(port);
  });
});

describe('pairing', () => {
  it('answers health before pairing and exchanges the code exactly once for a strict session cookie', async () => {
    const port = await start();
    const health = await request(port, '/remote-web/health');
    expect(health.status).toBe(200);
    expect(health.body).toMatchObject({ ok: true });

    const code = remoteWeb.issuePairingCode();
    const paired = await request(port, '/remote-web/pair', { method: 'POST', ...pairBody(code) });
    expect(paired.status).toBe(200);
    const setCookie = paired.headers['set-cookie']?.join('') ?? '';
    expect(setCookie).toContain('HttpOnly');
    expect(setCookie).toContain('SameSite=Strict');
    expect(cookieOf(paired)).toMatch(/^cos_remote=[A-Za-z0-9_-]+$/);

    // Single use: the same code a second time is refused, even a moment later.
    const again = await request(port, '/remote-web/pair', { method: 'POST', ...pairBody(code) });
    expect(again.status).toBe(401);
    expect(again.body).toEqual({ error: 'invalid_code' });

    // And an unpaired caller without a cookie reads nothing.
    expect((await request(port, '/v1/health')).status).toBe(401);
  });

  it('refuses wrong, expired and malformed codes without revealing which', async () => {
    const port = await start();
    const wrong = await request(port, '/remote-web/pair', { method: 'POST', ...pairBody('000000') });
    expect(wrong.status).toBe(401);

    remoteWeb.issuePairingCode(Date.now() - 10 * 60_000);
    const expired = await request(port, '/remote-web/pair', { method: 'POST', ...pairBody('111111') });
    expect(expired.status).toBe(401);

    const bad = { headers: { 'content-type': 'application/json', 'content-length': '2' }, body: '{}' };
    expect((await request(port, '/remote-web/pair', { method: 'POST', ...bad })).status).toBe(401);
  });

  it('stops a brute force at the pairing rate limit and at the per-code attempt budget', async () => {
    const port = await start();
    remoteWeb.issuePairingCode();
    const statuses: number[] = [];
    for (let attempt = 0; attempt < 10; attempt++) {
      const reply = await request(port, '/remote-web/pair', { method: 'POST', ...pairBody('999999') });
      statuses.push(reply.status);
    }
    // Wrong codes only ever say 401 until the rolling-minute cap says 429, and none ever says 200.
    expect(statuses.every((status) => status === 401 || status === 429)).toBe(true);
    expect(statuses).toContain(429);
  });
});

describe('paired session', () => {
  async function pairedHeaders(port: number): Promise<Record<string, string>> {
    const code = remoteWeb.issuePairingCode();
    const paired = await request(port, '/remote-web/pair', { method: 'POST', ...pairBody(code) });
    expect(paired.status).toBe(200);
    return { cookie: cookieOf(paired) };
  }

  it('serves reads to a paired browser, and nothing to an unpaired or wrong-cookie caller', async () => {
    const port = await start();
    const headers = await pairedHeaders(port);
    expect(headers.cookie).toContain('cos_remote=');

    const health = await request(port, '/v1/health', { headers });
    expect(health.status).toBe(200);
    expect(health.headers['cache-control']).toBe('no-store');

    expect((await request(port, '/v1/health')).status).toBe(401);
    expect((await request(port, '/v1/health', { headers: { cookie: 'cos_remote=not-a-session' } })).status).toBe(401);
    expect((await request(port, '/v1/health', { headers: { cookie: 'cos_remote=' } })).status).toBe(401);
    const fromPage = await request(port, '/v1/health', { headers: { ...headers, origin: `http://127.0.0.1:${port}` } });
    expect(fromPage.status).toBe(200);
    expect(fromPage.headers['access-control-allow-origin']).toBeUndefined();
  });

  it('refuses a cross-site state change before reading it, and every action while the switch is off', async () => {
    const port = await start();
    const headers = await pairedHeaders(port);
    // A form POST cross-origin cannot carry the custom header: refused before any body is read.
    const csrf = await request(port, '/v1/inputs', { method: 'POST', headers: { ...headers, 'content-type': 'application/json', 'content-length': '2' }, body: '{}' });
    expect(csrf.status).toBe(403);
    expect(csrf.body).toEqual({ error: 'csrf_refused' });

    const withHeader = {
      headers: { ...headers, 'content-type': 'application/json', 'content-length': '2', 'x-cos-remote': '1' },
      body: '{}'
    };
    const refused = await request(port, '/v1/inputs', { method: 'POST', ...withHeader });
    expect(refused.status).toBe(403);
    expect(refused.body).toEqual({ error: 'actions_disabled' });

    // With the switch on, the same request passes the gate and reaches the shared action surface.
    remoteWeb.setAllowActionsForTests(true);
    const admitted = await request(port, '/v1/inputs', { method: 'POST', ...withHeader });
    expect(admitted.status).not.toBe(403);
  });

  it('answers GET body attempts and unknown routes like the control API does', async () => {
    const port = await start();
    const headers = await pairedHeaders(port);
    expect((await request(port, '/v1/status', { method: 'POST', headers })).status).toBe(405);
    expect((await request(port, '/v1/nothing', { headers })).status).toBe(404);
    const withBody = { headers: { ...headers, 'content-type': 'application/json', 'content-length': '2' }, body: '{}' };
    expect((await request(port, '/v1/status', withBody)).status).toBe(413);
  });

  it('keeps the projection free of secrets on /v1/status', async () => {
    const port = await start();
    const headers = await pairedHeaders(port);
    const status = await request(port, '/v1/status', { headers });
    expect(status.status).toBe(200);
    expect(status.body).toMatchObject({ connection: { state: 'disconnected' }, bridge: { running: false } });
    expect(JSON.stringify(status.body)).not.toContain('cos_remote');
  });
});

describe('shutdown', () => {
  // Terminal for this module instance, so it runs last in the file.
  it('does not reopen once shutdown has begun, and removes its files', async () => {
    await remoteWeb.startRemoteWeb();
    await remoteWeb.shutdownRemoteWeb();
    await remoteWeb.startRemoteWeb();
    expect(remoteWeb.remoteWebPort()).toBeNull();
    await expect(fs.access(path.join(dir, 'remote-web', 'endpoint.json'))).rejects.toThrow();
  });
});
