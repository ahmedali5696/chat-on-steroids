/**
 * Contract for the remote web listener (`src/main/remote-web/server.ts`): the opt-in HTTP
 * server that lets the person open this app's own interface from a paired browser on
 * another device. The listener, pairing and session auth come first; the browser interface
 * itself is served behind the same routes by a later change.
 */

/** Protocol version; bumped when a route or the pairing answer changes shape. */
export const REMOTE_WEB_PROTOCOL = 1;

/** The session cookie's name. Always sent HttpOnly and SameSite=Strict, scoped to the listener. */
export const REMOTE_WEB_SESSION_COOKIE = 'cos_remote_session';

/** The routes the listener serves today. Anything else answers 404. */
export const REMOTE_WEB_ROUTES = ['/pair', '/v1/health', '/v1/session/revoke'] as const;

/** What the app writes to `userData/remote-web/pairing.json` while the listener runs. */
export interface RemoteWebPairing {
  protocol: number;
  port: number;
  /** Six digits, typed on the other device. Single use, and dead ten minutes after issue. */
  code: string;
  /** ISO timestamp; after it the code is refused even if it was never used. */
  expiresAt: string;
  appVersion: string;
}

/** What `GET /v1/health` answers to a paired session. */
export interface RemoteWebHealth {
  ok: true;
  protocol: number;
  appVersion: string;
  /** Live sessions, capped, so a lost phone is visible in Settings in a later change. */
  sessions: number;
  /** Whether an unused pairing code is waiting right now. */
  pairingActive: boolean;
}

/** The answer to a successful pairing. The session token itself lives in the cookie only. */
export interface RemoteWebPaired {
  ok: true;
  protocol: number;
}
