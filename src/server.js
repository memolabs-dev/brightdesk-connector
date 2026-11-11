// Brightdesk connector: one remote MCP server (Streamable HTTP, stateless) that ChatGPT and Claude can both use.
// It also hosts its own small OAuth authorization server, so the whole demo runs as one process on one URL.
import express from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { createMcpExpressApp } from '@modelcontextprotocol/sdk/server/express.js';
import { mcpAuthRouter, getOAuthProtectedResourceMetadataUrl } from '@modelcontextprotocol/sdk/server/auth/router.js';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { BrightdeskAuthProvider } from './auth.js';
import { registerTools } from './tools.js';
import { freshStore } from './data.js';

// Each connection (one OAuth client registration) gets its own fresh copy of the sample data,
// so two prospects trying the demo never see each other's actions. Oldest copies are dropped first.
const MAX_WORKSPACES = 200;

export function createApp({ publicUrl, key }) {
  const base = new URL(publicUrl);
  const mcpUrl = new URL('/mcp', base);
  const workspaces = new Map();
  const storeFor = (clientId) => {
    let s = workspaces.get(clientId);
    if (s) { workspaces.delete(clientId); workspaces.set(clientId, s); return s; }
    s = freshStore();
    workspaces.set(clientId, s);
    while (workspaces.size > MAX_WORKSPACES) workspaces.delete(workspaces.keys().next().value);
    return s;
  };
  const provider = new BrightdeskAuthProvider(mcpUrl, key);

  // Behind Traefik the Host header is the public hostname, so allow it alongside localhost.
  const app = createMcpExpressApp({ host: '0.0.0.0', allowedHosts: [base.hostname, 'localhost', '127.0.0.1'] });
  app.set('trust proxy', 1);

  // One line per request (no tokens, no bodies): enough to see how an assistant walks the flow.
  if (process.env.LOG_REQUESTS !== '0') {
    app.use((req, res, next) => {
      const t = Date.now();
      res.on('finish', () => console.log(`${req.method} ${req.path} ${res.statusCode} ${Date.now() - t}ms`));
      next();
    });
  }

  // OAuth: /authorize, /token, /register, /revoke and both .well-known metadata documents.
  app.use(mcpAuthRouter({
    provider,
    issuerUrl: base,
    resourceServerUrl: mcpUrl,
    scopesSupported: ['brightdesk'],
    resourceName: 'Brightdesk (demo)',
    // The SDK limits per IP, and Claude's and ChatGPT's servers share outgoing IPs, so all
    // prospects would share the defaults (20 registrations an hour). Raised, still bounded.
    clientRegistrationOptions: { rateLimit: { windowMs: 60 * 60000, max: 200 } },
    tokenOptions: { rateLimit: { windowMs: 15 * 60000, max: 500 } },
  }));

  // The sign-in page posts here; the person chooses their own account.
  app.post('/login', express.urlencoded({ extended: false }), (req, res) => {
    const target = provider.completeLogin(String(req.body.login_id || ''), String(req.body.user || ''));
    if (!target) return res.status(400).type('text').send('This sign-in link has expired. Go back to the assistant and connect again.');
    res.redirect(302, target);
  });

  app.get('/', (_req, res) => res.type('text').send('Brightdesk connector demo. MCP endpoint: ' + mcpUrl.href));

  const auth = requireBearerAuth({
    verifier: provider,
    resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(mcpUrl),
    expectedResource: mcpUrl,
  });

  app.post('/mcp', auth, async (req, res) => {
    const server = new McpServer({ name: 'brightdesk', title: 'Brightdesk', version: '0.1.0' });
    registerTools(server, storeFor(req.auth.clientId));
    try {
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      res.on('close', () => { transport.close(); server.close(); });
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (error) {
      console.error('MCP request failed:', error);
      if (!res.headersSent) res.status(500).json({ jsonrpc: '2.0', error: { code: -32603, message: 'Internal server error' }, id: null });
    }
  });
  const notAllowed = (_req, res) => res.status(405).json({ jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed.' }, id: null });
  app.get('/mcp', notAllowed);
  app.delete('/mcp', notAllowed);

  return { app, storeFor, provider, mcpUrl };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT || 8787);
  const host = process.env.HOST || '127.0.0.1';
  const publicUrl = process.env.PUBLIC_URL || `http://localhost:${port}`;
  const { app, mcpUrl } = createApp({ publicUrl });
  app.listen(port, host, () => console.log(`Brightdesk connector on http://${host}:${port}, public MCP URL ${mcpUrl.href}`));
}
