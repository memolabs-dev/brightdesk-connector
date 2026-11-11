// A small OAuth 2.1 authorization server for the demo, built on the MCP SDK's OAuthServerProvider
// interface and modelled on its demoInMemoryOAuthProvider example. Each person signs in as
// themselves, and every token is tied to that person, so tools act with their permissions only.
// Demo limits: tokens live in memory, and the sign-in page offers two sample accounts, no passwords.
import { randomUUID } from 'node:crypto';
import { InvalidRequestError, InvalidGrantError, InvalidTokenError } from '@modelcontextprotocol/sdk/server/auth/errors.js';
import { USERS } from './data.js';

const ACCESS_TTL_S = 3600;
const CODE_TTL_MS = 5 * 60000;
const MAX_ENTRIES = 2000; // the demo keeps everything in memory, so every map is capped

// Insert into a Map and drop the oldest entries beyond the cap.
function capSet(map, key, value) {
  map.set(key, value);
  while (map.size > MAX_ENTRIES) map.delete(map.keys().next().value);
}

class ClientsStore {
  constructor() { this.clients = new Map(); }
  async getClient(id) { return this.clients.get(id); }
  // Dynamic client registration: what Claude calls "Register automatically".
  async registerClient(client) { capSet(this.clients, client.client_id, client); return client; }
}

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

export class BrightdeskAuthProvider {
  constructor(resourceUrl) {
    this.resourceUrl = resourceUrl;
    this.clientsStore = new ClientsStore();
    this.pending = new Map(); // loginId -> { client, params, createdAt }
    this.codes = new Map(); // code -> { client, params, userId, createdAt }
    this.tokens = new Map(); // access token -> { clientId, userId, scopes, expiresAt, resource }
    this.refresh = new Map(); // refresh token -> { clientId, userId, scopes, resource }
  }

  // Step 1: the assistant sends the person here. We show the Brightdesk sign-in page.
  async authorize(client, params, res) {
    if (!client.redirect_uris.includes(params.redirectUri)) throw new InvalidRequestError('Unregistered redirect_uri');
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
    return this.issue(client.client_id, c.userId, c.params.scopes || [], this.resourceUrl);
  }

  async exchangeRefreshToken(client, refreshToken) {
    const r = this.refresh.get(refreshToken);
    if (!r || r.clientId !== client.client_id) throw new InvalidGrantError('Invalid refresh token');
    this.refresh.delete(refreshToken); // rotate
    return this.issue(r.clientId, r.userId, r.scopes, r.resource);
  }

  issue(clientId, userId, scopes, resource) {
    const access = randomUUID();
    const refresh = randomUUID();
    capSet(this.tokens, access, { clientId, userId, scopes, resource, expiresAt: Math.floor(Date.now() / 1000) + ACCESS_TTL_S });
    capSet(this.refresh, refresh, { clientId, userId, scopes, resource });
    return { access_token: access, token_type: 'bearer', expires_in: ACCESS_TTL_S, refresh_token: refresh, scope: scopes.join(' ') };
  }

  async verifyAccessToken(token) {
    const t = this.tokens.get(token);
    if (!t || t.expiresAt < Date.now() / 1000) throw new InvalidTokenError('Invalid or expired token');
    // extra.userId travels with every tool call, so a tool always knows who is asking.
    return { token, clientId: t.clientId, scopes: t.scopes, expiresAt: t.expiresAt, resource: t.resource, extra: { userId: t.userId } };
  }

  async revokeToken(_client, { token }) {
    this.tokens.delete(token);
    this.refresh.delete(token);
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
