// End-to-end: real HTTP, the full OAuth sign-in (registration, PKCE, token) and the official MCP client.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createApp } from '../src/server.js';
import { clientRef } from '../src/auth.js';

const PORT = 8799;
const BASE = `http://localhost:${PORT}`;
let httpServer, ctx;

before(async () => {
  ctx = createApp({ publicUrl: BASE, key: 'test-key-0123456789abcdef0123456789abcdef' }); // gitleaks:allow (fake test key)
  await new Promise((r) => { httpServer = ctx.app.listen(PORT, '127.0.0.1', r); });
});
after(() => httpServer.close());

const b64url = (buf) => buf.toString('base64url');

// Walks the same steps ChatGPT or Claude take when a person connects the app.
async function signIn(userId) {
  const prm = await (await fetch(`${BASE}/.well-known/oauth-protected-resource/mcp`)).json();
  const asMeta = await (await fetch(new URL('/.well-known/oauth-authorization-server', prm.authorization_servers[0]))).json();
  const redirect = 'http://localhost/callback';
  const reg = await (await fetch(asMeta.registration_endpoint, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: 'Test assistant', redirect_uris: [redirect], token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'] }),
  })).json();
  const verifier = b64url(randomBytes(32));
  const challenge = b64url(createHash('sha256').update(verifier).digest());
  const authUrl = new URL(asMeta.authorization_endpoint);
  for (const [k, v] of Object.entries({ response_type: 'code', client_id: reg.client_id, redirect_uri: redirect, code_challenge: challenge, code_challenge_method: 'S256', state: 'xyz', resource: `${BASE}/mcp`, scope: 'brightdesk' })) authUrl.searchParams.set(k, v);
  const page = await (await fetch(authUrl)).text();
  assert.match(page, /Sign in to Brightdesk/);
  const loginId = page.match(/name="login_id" value="([^"]+)"/)[1];
  const login = await fetch(`${BASE}/login`, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ login_id: loginId, user: userId }) });
  assert.equal(login.status, 302);
  const back = new URL(login.headers.get('location'));
  assert.equal(back.searchParams.get('state'), 'xyz');
  const tok = await (await fetch(asMeta.token_endpoint, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code: back.searchParams.get('code'), code_verifier: verifier, client_id: reg.client_id, redirect_uri: redirect, resource: `${BASE}/mcp` }),
  })).json();
  assert.ok(tok.access_token, JSON.stringify(tok));
  const client = new Client({ name: 'test', version: '1.0.0' });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${BASE}/mcp`), { requestInit: { headers: { authorization: `Bearer ${tok.access_token}` } } }));
  client.store = () => ctx.storeFor(clientRef(reg.client_id));
  client.token = tok.access_token;
  client.clientId = reg.client_id;
  return client;
}

test('without a token the server answers 401 and points to its sign-in metadata', async () => {
  const res = await fetch(`${BASE}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }) });
  assert.equal(res.status, 401);
  assert.match(res.headers.get('www-authenticate'), /resource_metadata=".*oauth-protected-resource\/mcp"/);
});

test('every tool says whether it only reads', async () => {
  const lea = await signIn('lea');
  const { tools } = await lea.listTools();
  assert.deepEqual(tools.map((t) => t.name).sort(), ['agency_report', 'list_overdue_invoices', 'prepare_reminders', 'record_payment', 'send_reminders']);
  for (const t of tools) assert.equal(typeof t.annotations?.readOnlyHint, 'boolean', t.name);
  await lea.close();
});

test('Lea only sees invoices on her projects; Sam sees all of them', async () => {
  const lea = await signIn('lea');
  const sam = await signIn('sam');
  const l = await lea.callTool({ name: 'list_overdue_invoices', arguments: {} });
  const s = await sam.callTool({ name: 'list_overdue_invoices', arguments: {} });
  assert.deepEqual(l.structuredContent.invoices.map((i) => i.client), ['Martin & Co', 'Atelier Rive']);
  assert.equal(s.structuredContent.invoices.length, 3);
  await lea.close(); await sam.close();
});

test('the agency report is refused to Lea and given to Sam', async () => {
  const lea = await signIn('lea');
  const sam = await signIn('sam');
  const l = await lea.callTool({ name: 'agency_report', arguments: {} });
  assert.equal(l.isError, true);
  assert.doesNotMatch(JSON.stringify(l), /720/);
  const s = await sam.callTool({ name: 'agency_report', arguments: {} });
  assert.equal(s.structuredContent.dayRates.Ines, 720);
  await lea.close(); await sam.close();
});

test('reminders go out only from a preview, once, and only by the person who saw it', async () => {
  const lea = await signIn('lea');
  const sam = await signIn('sam');
  const blind = await lea.callTool({ name: 'send_reminders', arguments: { draft_id: 'made-up' } });
  assert.equal(blind.isError, true);
  assert.equal(lea.store().sentReminders.length, 0);

  const preview = await lea.callTool({ name: 'prepare_reminders', arguments: {} });
  assert.equal(preview.structuredContent.reminders.length, 2);
  assert.equal(lea.store().sentReminders.length, 0, 'a preview sends nothing');
  const draft = preview.structuredContent.draft_id;

  const stolen = await sam.callTool({ name: 'send_reminders', arguments: { draft_id: draft } });
  assert.equal(stolen.isError, true);

  const sent = await lea.callTool({ name: 'send_reminders', arguments: { draft_id: draft } });
  assert.equal(sent.structuredContent.sent.length, 2);
  const again = await lea.callTool({ name: 'send_reminders', arguments: { draft_id: draft } });
  assert.equal(again.isError, true);
  assert.equal(lea.store().sentReminders.length, 2, 'a retry sends nothing more');
  await lea.close(); await sam.close();
});

test('a retried payment with the same request_id is recorded once', async () => {
  const lea = await signIn('lea');
  const args = { invoice_id: 'INV-2026-118', request_id: 'pay-7f3a9c21' };
  const first = await lea.callTool({ name: 'record_payment', arguments: args });
  const retry = await lea.callTool({ name: 'record_payment', arguments: args });
  assert.equal(first.structuredContent.duplicate, false);
  assert.equal(retry.structuredContent.duplicate, true);
  assert.equal(retry.structuredContent.receipt, first.structuredContent.receipt);
  assert.equal(lea.store().charges.length, 1);
  const outside = await lea.callTool({ name: 'record_payment', arguments: { invoice_id: 'INV-2026-124', request_id: 'pay-other-1' } });
  assert.equal(outside.isError, true, 'Nomad Cafe is not on her projects');
  await lea.close();
});

test('two connections never share data', async () => {
  const a = await signIn('lea');
  const b = await signIn('lea');
  await a.callTool({ name: 'record_payment', arguments: { invoice_id: 'INV-2026-121', request_id: 'pay-isolation-1' } });
  const seenByB = await b.callTool({ name: 'list_overdue_invoices', arguments: {} });
  assert.ok(seenByB.structuredContent.invoices.some((i) => i.id === 'INV-2026-121'), 'the other visitor still sees it unpaid');
  await a.close(); await b.close();
});

test('registration refuses any callback that is not ChatGPT, Claude or loopback', async () => {
  const reg = (uri) => fetch(`${BASE}/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_name: 'x', redirect_uris: [uri], token_endpoint_auth_method: 'none' }) });
  assert.equal((await reg('https://evil.example/cb')).status, 400);
  assert.equal((await reg('https://claude.ai.evil.example/api/mcp/auth_callback')).status, 400);
  assert.equal((await reg('https://claude.ai/api/mcp/auth_callback')).status, 201);
  assert.equal((await reg('https://chatgpt.com/connector/oauth/abc123')).status, 201);
});

test('a request_id reused for another invoice is refused, and paid invoices are not chased', async () => {
  const lea = await signIn('lea');
  const preview = await lea.callTool({ name: 'prepare_reminders', arguments: {} });
  await lea.callTool({ name: 'record_payment', arguments: { invoice_id: 'INV-2026-118', request_id: 'pay-reuse-01' } });
  const reused = await lea.callTool({ name: 'record_payment', arguments: { invoice_id: 'INV-2026-121', request_id: 'pay-reuse-01' } });
  assert.equal(reused.isError, true);
  const sent = await lea.callTool({ name: 'send_reminders', arguments: { draft_id: preview.structuredContent.draft_id } });
  assert.deepEqual(sent.structuredContent.sent.map((s) => s.invoiceId), ['INV-2026-121'], 'Martin & Co paid after the preview');
  await lea.close();
});

test('a restart keeps the registration and the sign-in (same key)', async () => {
  const lea = await signIn('lea');
  const restarted = createApp({ publicUrl: BASE, key: 'test-key-0123456789abcdef0123456789abcdef' }); // gitleaks:allow (fake test key)
  const client = await restarted.provider.clientsStore.getClient(lea.clientId);
  assert.ok(client, 'the client_id is still known');
  const info = await restarted.provider.verifyAccessToken(lea.token);
  assert.equal(info.extra.userId, 'lea');
  const otherKey = createApp({ publicUrl: BASE, key: 'another-key-0123456789abcdef0123456789abcd' }); // gitleaks:allow (fake test key)
  await assert.rejects(otherKey.provider.verifyAccessToken(lea.token));
  assert.equal(await otherKey.provider.clientsStore.getClient(lea.clientId), undefined);
  await lea.close();
});
