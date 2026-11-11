// A small OAuth 2.1 authorization server for the demo, built on the MCP SDK's OAuthServerProvider
// interface and modelled on its demoInMemoryOAuthProvider example. Each person signs in as
// themselves, and every token is tied to that person, so tools act with their permissions only.
//
// Client registrations and tokens are signed with a server key instead of being kept in memory.
// Claude keeps the client_id it registered for a connector, so a registration that vanished on a
// restart would break the connector for good ("server configuration issue"). Signed, they survive
// restarts and redeploys. Only short-lived sign-in state (5 minutes) stays in memory.
import { randomUUID, randomBytes, createHmac, createHash, timingSafeEqual } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { InvalidGrantError, InvalidTokenError, InvalidClientMetadataError } from '@modelcontextprotocol/sdk/server/auth/errors.js';
import { USERS } from './data.js';

const ACCESS_TTL_S = 3600;
const REFRESH_TTL_S = 30 * 86400;
const CODE_TTL_MS = 5 * 60000;
const MAX_ENTRIES = 2000; // what still lives in memory is capped

// Insert into a Map and drop the oldest entries beyond the cap.
function capSet(map, key, value, cap = MAX_ENTRIES) {
  map.set(key, value);
  while (map.size > cap) map.delete(map.keys().next().value);
}

// The signing key: BRIGHTDESK_KEY_FILE, else a .key file at the app root (never pushed: deploy/push.sh
// skips dot files), else a random key for this run only.
function loadKey() {
  const fallback = fileURLToPath(new URL('../.key', import.meta.url));
  const file = process.env.BRIGHTDESK_KEY_FILE || (existsSync(fallback) ? fallback : null);
  if (file) {
    const key = readFileSync(file, 'utf8').trim();
    if (key.length < 32) throw new Error(`${file} must hold at least 32 characters`);
    return key;
  }
  console.warn('BRIGHTDESK_KEY_FILE not set: using a random key, sign-ins will not survive a restart');
  return randomBytes(32).toString('hex');
}

const b64 = (s) => Buffer.from(s).toString('base64url');
const unb64 = (s) => Buffer.from(s, 'base64url').toString('utf8');

function makeSigner(key) {
  const mac = (kind, payload) => createHmac('sha256', key).update(`${kind}.${payload}`).digest('base64url');
  return {
    sign(kind, obj) {
      const payload = b64(JSON.stringify(obj));
      return `${kind}.${payload}.${mac(kind, payload)}`;
    },
    open(kind, token) {
      const parts = String(token).split('.');
      if (parts.length !== 3 || parts[0] !== kind) return null;
      const expected = Buffer.from(mac(kind, parts[1]));
      const given = Buffer.from(parts[2]);
      if (expected.length !== given.length || !timingSafeEqual(expected, given)) return null;
      try { return JSON.parse(unb64(parts[1])); } catch { return null; }
    },
    secretFor(clientId) { return createHmac('sha256', key).update(`secret.${clientId}`).digest('hex'); },
  };
}

// Short, stable name for a client, used in tokens and to pick the visitor's workspace.
export const clientRef = (clientId) => createHash('sha256').update(clientId).digest('base64url').slice(0, 22);

// Only the assistants' own callbacks, and loopback for local tools (MCP Inspector, Claude Code).
// Anything else would turn this domain into an open redirector.
// Claude: support.claude.com/en/articles/11175166. ChatGPT: developers.openai.com/plugins/build/auth.
const EXACT_REDIRECTS = new Set([
  'https://claude.ai/api/mcp/auth_callback',
  'https://claude.com/api/mcp/auth_callback',
  'https://chatgpt.com/connector_platform_oauth_redirect',
]);
function allowedRedirect(uri) {
  if (EXACT_REDIRECTS.has(uri)) return true;
  let u;
  try { u = new URL(uri); } catch { return false; }
  if (u.protocol === 'https:' && u.hostname === 'chatgpt.com' && /^\/connector\/oauth\/[A-Za-z0-9_-]+$/.test(u.pathname) && !u.search) return true;
  return u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1');
}

// Dynamic client registration ("Register automatically" in Claude). Nothing is stored:
// the client_id carries the registered metadata, signed, and the secret is derived from it.
const KEPT = ['redirect_uris', 'client_name', 'token_endpoint_auth_method', 'grant_types', 'response_types', 'scope'];
class SignedClientsStore {
  constructor(signer) { this.signer = signer; }
  async getClient(id) {
    const meta = this.signer.open('c', id);
    if (!meta) return undefined;
    const client = { ...meta.m, client_id: id, client_id_issued_at: meta.iat };
    if (meta.m.token_endpoint_auth_method !== 'none') {
      client.client_secret = this.signer.secretFor(id);
      client.client_secret_expires_at = 0;
    }
    return client;
  }
  async registerClient(client) {
    const uris = client.redirect_uris || [];
    if (!uris.length || uris.length > 5 || !uris.every(allowedRedirect)) {
      throw new InvalidClientMetadataError('redirect_uris must be the ChatGPT or Claude callback, or a loopback address');
    }
    const m = {};
    for (const k of KEPT) if (client[k] !== undefined) m[k] = client[k];
    if (m.client_name) m.client_name = String(m.client_name).slice(0, 100);
    // n makes every registration distinct, so each connection still gets its own workspace.
    const id = this.signer.sign('c', { m, iat: client.client_id_issued_at || Math.floor(Date.now() / 1000), n: randomUUID() });
    return this.getClient(id);
  }
}

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

export class BrightdeskAuthProvider {
  constructor(resourceUrl, key = loadKey()) {
    this.resourceUrl = resourceUrl;
    this.signer = makeSigner(key);
    this.clientsStore = new SignedClientsStore(this.signer);
    this.pending = new Map(); // loginId -> { client, params, createdAt }
    this.codes = new Map(); // code -> { client, params, userId, createdAt }
    this.usedRefresh = new Map(); // refresh token ids already exchanged, so each one works once
  }

  // Step 1: the assistant sends the person here. We show the Brightdesk sign-in page.
  async authorize(client, params, res) {
    // The SDK has already matched redirect_uri against the registered ones (loopback port relaxation included).
    const loginId = randomUUID();
    capSet(this.pending, loginId, { client, params, createdAt: Date.now() });
    res.status(200).type('html').send(loginPage(loginId, client.client_name));
  }

  // Step 2: the person picks their account; we issue a one-time code bound to them.
  completeLogin(loginId, userId) {
    const p = this.pending.get(loginId);
    this.pending.delete(loginId);
    if (!p || Date.now() - p.createdAt > CODE_TTL_MS || !USERS[userId]) return null;
    const code = randomUUID();
    capSet(this.codes, code, { ...p, userId, createdAt: Date.now() });
    const target = new URL(p.params.redirectUri);
    target.searchParams.set('code', code);
    if (p.params.state !== undefined) target.searchParams.set('state', p.params.state);
    return target.toString();
  }

  async challengeForAuthorizationCode(_client, code) {
    const c = this.codes.get(code);
    if (!c) throw new InvalidGrantError('Invalid authorization code');
    return c.params.codeChallenge;
  }

  // Step 3: the assistant swaps the code for tokens (the SDK has already checked PKCE).
  async exchangeAuthorizationCode(client, code) {
    const c = this.codes.get(code);
    this.codes.delete(code);
    if (!c || Date.now() - c.createdAt > CODE_TTL_MS) throw new InvalidGrantError('Invalid or expired authorization code');
    if (c.client.client_id !== client.client_id) throw new InvalidGrantError('Code was issued to another client');
    if (c.params.resource && String(c.params.resource).replace(/\/$/, '') !== String(this.resourceUrl).replace(/\/$/, '')) {
      throw new InvalidGrantError('Code was issued for another resource');
    }
    return this.issue(clientRef(client.client_id), c.userId, c.params.scopes || []);
  }

  async exchangeRefreshToken(client, refreshToken) {
    const r = this.signer.open('r', refreshToken);
    if (!r || r.c !== clientRef(client.client_id) || r.exp < Date.now() / 1000) throw new InvalidGrantError('Invalid refresh token');
    if (this.usedRefresh.has(r.j)) throw new InvalidGrantError('Refresh token already used');
    capSet(this.usedRefresh, r.j, true); // rotate (best effort: forgotten on restart, the token still expires)
    return this.issue(r.c, r.u, r.s);
  }

  issue(ref, userId, scopes) {
    const now = Math.floor(Date.now() / 1000);
    const access = this.signer.sign('a', { c: ref, u: userId, s: scopes, exp: now + ACCESS_TTL_S });
    const refresh = this.signer.sign('r', { c: ref, u: userId, s: scopes, exp: now + REFRESH_TTL_S, j: randomUUID() });
    return { access_token: access, token_type: 'bearer', expires_in: ACCESS_TTL_S, refresh_token: refresh, scope: scopes.join(' ') };
  }

  async verifyAccessToken(token) {
    const t = this.signer.open('a', token);
    if (!t || t.exp < Date.now() / 1000 || !USERS[t.u]) throw new InvalidTokenError('Invalid or expired token');
    // extra.userId travels with every tool call, so a tool always knows who is asking.
    // Every token is minted for this server's /mcp only, so its resource is that URL.
    return { token, clientId: t.c, scopes: t.s, expiresAt: t.exp, resource: this.resourceUrl, extra: { userId: t.u } };
  }
}

function loginPage(loginId, clientName) {
  const who = clientName ? esc(clientName) : 'An AI assistant';
  const button = (id) => {
    const u = USERS[id];
    const role = u.role === 'admin' ? 'agency admin' : 'project manager';
    return `<button name="user" value="${id}"><strong>${esc(u.name)}</strong><span>${role}</span></button>`;
  };
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in to Brightdesk</title><meta name="robots" content="noindex">
<style>
:root{color-scheme:light dark;--bg:#f4f5f7;--card:#fff;--fg:#16181d;--muted:#5b6170;--line:#d9dce3;--accent:#2f5bd3}
@media (prefers-color-scheme:dark){:root{--bg:#121318;--card:#1c1e25;--fg:#eceef3;--muted:#a3a8b5;--line:#2e313b;--accent:#8aa8ff}}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 -apple-system,"Segoe UI",Roboto,sans-serif;display:grid;place-items:center;min-height:100vh;padding:16px;box-sizing:border-box}
main{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:28px;max-width:400px;width:100%;box-sizing:border-box}
h1{font-size:22px;margin:0 0 6px}p{margin:0 0 18px;color:var(--muted)}form{display:flex;flex-direction:column;gap:10px}
button{display:flex;flex-direction:column;align-items:flex-start;gap:2px;min-height:56px;padding:12px 14px;border:1px solid var(--line);border-radius:10px;background:transparent;color:var(--fg);font:inherit;cursor:pointer;text-align:left}
button:hover,button:focus-visible{border-color:var(--accent);outline:2px solid var(--accent);outline-offset:1px}button span{color:var(--muted);font-size:14px}
small{display:block;margin-top:16px;color:var(--muted)}
</style></head><body><main>
<h1>Sign in to Brightdesk</h1>
<p>${who} wants to use Brightdesk on your behalf. It will see only what your account can see.</p>
<form method="post" action="/login"><input type="hidden" name="login_id" value="${esc(loginId)}">${button('lea')}${button('sam')}</form>
<small>Demo: two sample accounts, made-up data.</small>
</main></body></html>`;
}
