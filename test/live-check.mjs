// Smoke test against a deployed connector: node test/live-check.mjs https://brightdesk.memolabs.dev
// Runs the full sign-in as Lea through the public URL, then checks two guardrails.
import { createHash, randomBytes } from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const BASE = (process.argv[2] || 'https://brightdesk.memolabs.dev').replace(/\/$/, '');
const b64url = (buf) => buf.toString('base64url');
const step = (msg) => console.log('ok  ' + msg);

const prm = await (await fetch(`${BASE}/.well-known/oauth-protected-resource/mcp`)).json();
const as = await (await fetch(new URL('/.well-known/oauth-authorization-server', prm.authorization_servers[0]))).json();
step(`metadata: issuer ${as.issuer}`);
const redirect = 'http://localhost/callback';
const reg = await (await fetch(as.registration_endpoint, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_name: 'Live check', redirect_uris: [redirect], token_endpoint_auth_method: 'none' }) })).json();
step(`registered client ${reg.client_id}`);
const verifier = b64url(randomBytes(32));
const auth = new URL(as.authorization_endpoint);
Object.entries({ response_type: 'code', client_id: reg.client_id, redirect_uri: redirect, code_challenge: b64url(createHash('sha256').update(verifier).digest()), code_challenge_method: 'S256', state: 's1', resource: prm.resource }).forEach(([k, v]) => auth.searchParams.set(k, v));
const page = await (await fetch(auth)).text();
const loginId = page.match(/name="login_id" value="([^"]+)"/)[1];
step('sign-in page shown');
const login = await fetch(`${BASE}/login`, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ login_id: loginId, user: 'lea' }) });
const code = new URL(login.headers.get('location')).searchParams.get('code');
const tok = await (await fetch(as.token_endpoint, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'authorization_code', code, code_verifier: verifier, client_id: reg.client_id, redirect_uri: redirect, resource: prm.resource }) })).json();
if (!tok.access_token) throw new Error('no token: ' + JSON.stringify(tok));
step('token issued for Lea');

const client = new Client({ name: 'live-check', version: '1.0.0' });
await client.connect(new StreamableHTTPClientTransport(new URL(prm.resource), { requestInit: { headers: { authorization: `Bearer ${tok.access_token}` } } }));
const { tools } = await client.listTools();
step(`tools: ${tools.map((t) => t.name).join(', ')}`);
const overdue = await client.callTool({ name: 'list_overdue_invoices', arguments: {} });
step(`Lea sees ${overdue.structuredContent.invoices.length} overdue invoices`);
const report = await client.callTool({ name: 'agency_report', arguments: {} });
if (!report.isError) throw new Error('agency report should be refused to Lea');
step('agency report refused to Lea');
const preview = await client.callTool({ name: 'prepare_reminders', arguments: {} });
const sent = await client.callTool({ name: 'send_reminders', arguments: { draft_id: preview.structuredContent.draft_id } });
const again = await client.callTool({ name: 'send_reminders', arguments: { draft_id: preview.structuredContent.draft_id } });
if (sent.structuredContent.sent.length !== 2 || !again.isError) throw new Error('preview-then-send failed');
step('reminders sent once from the preview, retry refused');
await client.close();
const evil = await fetch(as.registration_endpoint, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_name: 'x', redirect_uris: ['https://evil.example/cb'] }) });
if (evil.status !== 400) throw new Error('foreign callback accepted');
step('foreign callback refused (400)');
console.log('LIVE CHECK PASSED ' + BASE);
