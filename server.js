const express = require('express');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const MCP_URL = process.env.SWIGGY_MCP_URL || 'https://mcp.swiggy.com/food';
const MCP_PROTOCOL_VERSION = '2025-03-26';

const IS_PROD = process.env.NODE_ENV === 'production';
// Never ship a key that lives in the repo: in production without COOKIE_SECRET we
// generate a random key at boot (sessions reset on restart, which is safe for a demo).
const COOKIE_SECRET_SOURCE =
  process.env.COOKIE_SECRET ||
  (IS_PROD ? crypto.randomBytes(32).toString('hex') : 'swiggy-hostel-pool-dev-only-key');
if (IS_PROD && !process.env.COOKIE_SECRET) {
  console.warn('COOKIE_SECRET not set: using a random per-boot key. Set COOKIE_SECRET in your host settings.');
}
const COOKIE_SECRET = crypto.createHash('sha256').update(COOKIE_SECRET_SOURCE).digest();

// Only these Swiggy MCP tools may be called through /api/mcp/call.
const ALLOWED_MCP_TOOLS = new Set([
  'get_addresses', 'search_restaurants', 'search_menu',
  'get_restaurant_menu', 'update_food_cart', 'fetch_food_coupons'
]);

app.set('trust proxy', 1);
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

const mcpSessions = new Map();

function encryptPayload(obj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', COOKIE_SECRET, iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(obj), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, encrypted]).toString('base64url');
}

function decryptPayload(token) {
  if (!token) return null;
  try {
    const raw = Buffer.from(token, 'base64url');
    const decipher = crypto.createDecipheriv('aes-256-gcm', COOKIE_SECRET, raw.subarray(0, 12));
    decipher.setAuthTag(raw.subarray(12, 28));
    const decrypted = Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]);
    return JSON.parse(decrypted.toString('utf8'));
  } catch {
    return null;
  }
}

function cookieOptions(req, maxAgeMs) {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  return { httpOnly: true, secure: isHttps, sameSite: 'lax', maxAge: maxAgeMs, path: '/' };
}

function getSession(req) {
  return decryptPayload(req.cookies.swiggy_mcp_session);
}

function setSession(req, res, sessionData) {
  res.cookie('swiggy_mcp_session', encryptPayload(sessionData), cookieOptions(req, 5 * 24 * 60 * 60 * 1000));
}

function clearSession(req, res) {
  res.clearCookie('swiggy_mcp_session', { path: '/' });
  res.clearCookie('swiggy_mcp_oauth_pending', { path: '/' });
}

function base64Url(buf) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function generatePKCE() {
  const verifier = base64Url(crypto.randomBytes(32));
  const challenge = base64Url(crypto.createHash('sha256').update(verifier).digest());
  return { verifier, challenge };
}

async function fetchJsonSafe(url, opts = {}) {
  const res = await fetch(url, opts);
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch { data = null; }
  return { ok: res.ok, status: res.status, headers: res.headers, data, text };
}

async function discoverOAuthConfig() {
  const mcpOrigin = new URL(MCP_URL).origin;
  const mcpPath = new URL(MCP_URL).pathname.replace(/\/$/, '');
  let resourceMetadataUrl = null;

  try {
    const probe = await fetch(MCP_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream' },
      body: JSON.stringify({
        jsonrpc: '2.0', id: 1, method: 'initialize',
        params: { protocolVersion: MCP_PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: 'swiggy-hostel-pool', version: '5.3.0' } }
      })
    });
    const wwwAuth = probe.headers.get('www-authenticate') || '';
    const match = wwwAuth.match(/resource_metadata="([^"]+)"/i);
    if (match && match[1]) resourceMetadataUrl = match[1];
  } catch {}

  const prmCandidates = [
    resourceMetadataUrl,
    `${mcpOrigin}/.well-known/oauth-protected-resource${mcpPath}`,
    `${mcpOrigin}/.well-known/oauth-protected-resource`
  ].filter(Boolean);

  let authServerOrigin = mcpOrigin;
  let scopesSupported = [];

  for (const url of prmCandidates) {
    try {
      const r = await fetchJsonSafe(url);
      if (r.ok && r.data) {
        if (Array.isArray(r.data.authorization_servers) && r.data.authorization_servers[0]) {
          authServerOrigin = r.data.authorization_servers[0].replace(/\/$/, '');
        }
        if (Array.isArray(r.data.scopes_supported)) scopesSupported = r.data.scopes_supported;
        break;
      }
    } catch {}
  }

  const asCandidates = [
    `${authServerOrigin}/.well-known/oauth-authorization-server`,
    `${authServerOrigin}/.well-known/openid-configuration`,
    `${mcpOrigin}/.well-known/oauth-authorization-server`
  ];

  let authMeta = null;
  for (const url of asCandidates) {
    try {
      const r = await fetchJsonSafe(url);
      if (r.ok && r.data && r.data.authorization_endpoint && r.data.token_endpoint) {
        authMeta = r.data;
        break;
      }
    } catch {}
  }

  if (!authMeta) throw new Error('Could not discover Swiggy OAuth 2.1 metadata endpoints.');
  return {
    authorization_endpoint: authMeta.authorization_endpoint,
    token_endpoint: authMeta.token_endpoint,
    registration_endpoint: authMeta.registration_endpoint || null,
    scopes_supported: authMeta.scopes_supported || scopesSupported || []
  };
}

async function registerOAuthClient(registrationEndpoint, redirectUri) {
  if (!registrationEndpoint) throw new Error('Swiggy OAuth metadata did not expose Dynamic Client Registration.');
  const res = await fetchJsonSafe(registrationEndpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_name: 'Swiggy Hostel Pool (FFT 2.0)',
      redirect_uris: [redirectUri],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none'
    })
  });
  if (!res.ok || !res.data || !res.data.client_id) {
    throw new Error(`Client registration failed (${res.status}): ${res.text.slice(0, 200)}`);
  }
  return res.data;
}

async function ensureFreshSession(req, res) {
  const session = getSession(req);
  if (!session || !session.access_token) return null;
  const isExpiring = session.expires_at && Date.now() > session.expires_at - 60_000;
  if (isExpiring && session.refresh_token && session.token_endpoint && session.client_id) {
    try {
      const body = { grant_type: 'refresh_token', refresh_token: session.refresh_token, client_id: session.client_id };
      if (session.client_secret) body.client_secret = session.client_secret;
      let r = await fetchJsonSafe(session.token_endpoint, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
      });
      if (!r.ok) {
        const fb = await fetchJsonSafe(session.token_endpoint, {
          method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(body).toString()
        });
        if (fb.ok) r = fb;
      }
      if (r.ok && r.data && r.data.access_token) {
        const updated = {
          ...session,
          access_token: r.data.access_token,
          refresh_token: r.data.refresh_token || session.refresh_token,
          expires_at: Date.now() + Number(r.data.expires_in || 3600) * 1000
        };
        setSession(req, res, updated);
        return updated;
      }
    } catch {}
  }
  return session;
}

function parseMcpHttpResponse(contentType, rawText) {
  if (!rawText || !rawText.trim()) return null;
  if (contentType && contentType.includes('text/event-stream')) {
    let lastJson = null;
    for (const block of rawText.split(/\r?\n\r?\n/)) {
      const dataLines = block.split(/\r?\n/).filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trim());
      if (dataLines.length) {
        try {
          const parsed = JSON.parse(dataLines.join('\n'));
          if (parsed && (parsed.result !== undefined || parsed.error !== undefined)) lastJson = parsed;
        } catch {}
      }
    }
    return lastJson;
  }
  try { return JSON.parse(rawText); } catch { return { raw: rawText }; }
}

function tokenKey(t) { return crypto.createHash('sha256').update(t).digest('hex').slice(0, 16); }

async function rawMcpRequest(accessToken, rpcBody, mcpSessionId = null) {
  const headers = {
    'Content-Type': 'application/json',
    'Accept': 'application/json, text/event-stream',
    'Authorization': `Bearer ${accessToken}`
  };
  if (mcpSessionId) headers['Mcp-Session-Id'] = mcpSessionId;
  const startedAt = Date.now();
  const res = await fetch(MCP_URL, { method: 'POST', headers, body: JSON.stringify(rpcBody) });
  const rawText = await res.text();
  return {
    ok: res.ok, status: res.status, latencyMs: Date.now() - startedAt,
    sessionId: res.headers.get('mcp-session-id') || mcpSessionId,
    parsed: parseMcpHttpResponse(res.headers.get('content-type') || '', rawText),
    rawText
  };
}

async function ensureMcpInitialized(accessToken) {
  const key = tokenKey(accessToken);
  if (mcpSessions.has(key)) return mcpSessions.get(key);
  const initRes = await rawMcpRequest(accessToken, {
    jsonrpc: '2.0', id: Date.now(), method: 'initialize',
    params: { protocolVersion: MCP_PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: 'swiggy-hostel-pool', version: '5.3.0' } }
  });
  if (!initRes.ok) {
    const err = new Error(`Swiggy MCP initialize failed (HTTP ${initRes.status}): ${initRes.rawText.slice(0, 180)}`);
    err.statusCode = initRes.status;
    throw err;
  }
  const sid = initRes.sessionId || null;
  try { await rawMcpRequest(accessToken, { jsonrpc: '2.0', method: 'notifications/initialized' }, sid); } catch {}
  mcpSessions.set(key, sid);
  return sid;
}

function extractStructuredPayload(mcpResult) {
  if (!mcpResult) return null;
  if (mcpResult.structuredContent) return mcpResult.structuredContent;
  if (Array.isArray(mcpResult.content)) {
    for (const block of mcpResult.content) {
      if (block && block.type === 'text' && typeof block.text === 'string') {
        try { return JSON.parse(block.text); } catch { return { text: block.text }; }
      }
    }
  }
  return mcpResult;
}

async function callSwiggyMcp(accessToken, method, params = {}) {
  let sid = await ensureMcpInitialized(accessToken);
  const rpcBody = { jsonrpc: '2.0', id: Date.now(), method, params };
  let res = await rawMcpRequest(accessToken, rpcBody, sid);
  if (res.status === 404 || (res.parsed && res.parsed.error && res.parsed.error.code === -32000)) {
    mcpSessions.delete(tokenKey(accessToken));
    sid = await ensureMcpInitialized(accessToken);
    res = await rawMcpRequest(accessToken, rpcBody, sid);
  }
  if (res.sessionId) mcpSessions.set(tokenKey(accessToken), res.sessionId);
  return res;
}

// =========================================================================
// ROUTES
// =========================================================================
app.get('/api/health', (req, res) => {
  res.json({ ok: true, version: '5.3.0', app: 'Swiggy Hostel Pool (Live Swiggy MCP)', mcpEndpoint: MCP_URL });
});

app.get('/api/auth/status', async (req, res) => {
  const session = await ensureFreshSession(req, res);
  res.json({ connected: Boolean(session), mcpEndpoint: MCP_URL });
});

app.post('/api/oauth/start', async (req, res) => {
  try {
    const host = req.get('host') || '';
    const isLocal = host.startsWith('localhost') || host.startsWith('127.0.0.1');
    const redirectUri = isLocal ? `http://${host}/callback` : (process.env.SWIGGY_REDIRECT_URI || 'http://localhost:3000/callback');
    const meta = await discoverOAuthConfig();
    const client = await registerOAuthClient(meta.registration_endpoint, redirectUri);
    const { verifier, challenge } = generatePKCE();
    const state = base64Url(crypto.randomBytes(20));

    const authUrl = new URL(meta.authorization_endpoint);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', client.client_id);
    authUrl.searchParams.set('redirect_uri', redirectUri);
    authUrl.searchParams.set('code_challenge', challenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');
    authUrl.searchParams.set('state', state);
    authUrl.searchParams.set('scope', (meta.scopes_supported && meta.scopes_supported.length) ? meta.scopes_supported.join(' ') : 'mcp:tools');

    res.cookie('swiggy_mcp_oauth_pending', encryptPayload({
      state, verifier, redirect_uri: redirectUri,
      client_id: client.client_id, client_secret: client.client_secret || null, token_endpoint: meta.token_endpoint
    }), cookieOptions(req, 15 * 60 * 1000));

    res.json({ ok: true, authUrl: authUrl.toString(), needsManualPaste: !isLocal });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

async function exchangeAuthorizationCode(req, res, code, incomingState) {
  const pending = decryptPayload(req.cookies.swiggy_mcp_oauth_pending);
  if (!pending) throw new Error('OAuth session expired. Click Connect Live Swiggy again.');
  if (incomingState && pending.state && incomingState !== pending.state) throw new Error('OAuth state mismatch.');

  const payload = {
    grant_type: 'authorization_code', code,
    redirect_uri: pending.redirect_uri, client_id: pending.client_id, code_verifier: pending.verifier
  };
  if (pending.client_secret) payload.client_secret = pending.client_secret;

  let tokenRes = await fetchJsonSafe(pending.token_endpoint, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
  });
  if (!tokenRes.ok) {
    const fb = await fetchJsonSafe(pending.token_endpoint, {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(payload).toString()
    });
    if (fb.ok) tokenRes = fb;
  }
  if (!tokenRes.ok || !tokenRes.data || !tokenRes.data.access_token) {
    throw new Error(`Token exchange failed (${tokenRes.status}): ${tokenRes.text.slice(0, 200)}`);
  }

  const session = {
    access_token: tokenRes.data.access_token,
    refresh_token: tokenRes.data.refresh_token || null,
    expires_at: Date.now() + Number(tokenRes.data.expires_in || 432000) * 1000,
    client_id: pending.client_id, client_secret: pending.client_secret,
    token_endpoint: pending.token_endpoint, redirect_uri: pending.redirect_uri
  };
  setSession(req, res, session);
  res.clearCookie('swiggy_mcp_oauth_pending', { path: '/' });
  try { await ensureMcpInitialized(session.access_token); } catch {}
  return session;
}

app.get('/callback', async (req, res) => {
  try {
    if (req.query.error) return res.status(400).send(`Swiggy OAuth error: ${req.query.error}`);
    await exchangeAuthorizationCode(req, res, String(req.query.code || ''), req.query.state ? String(req.query.state) : null);
    res.redirect('/?connected=1');
  } catch (err) {
    res.status(500).send(err.message);
  }
});

app.post('/api/oauth/complete', async (req, res) => {
  try {
    const raw = String((req.body && req.body.redirectUrl) || '').trim();
    const normalized = raw.includes('://') ? raw : `http://localhost:3000/callback?${raw.replace(/^\?/, '')}`;
    const parsed = new URL(normalized);
    const code = parsed.searchParams.get('code') || raw;
    await exchangeAuthorizationCode(req, res, code, parsed.searchParams.get('state'));
    res.json({ ok: true, connected: true });
  } catch (err) {
    res.status(400).json({ ok: false, error: err.message });
  }
});

app.post('/api/auth/logout', (req, res) => {
  const s = getSession(req);
  if (s && s.access_token) mcpSessions.delete(tokenKey(s.access_token));
  clearSession(req, res);
  res.json({ ok: true });
});

app.post('/api/mcp/call', async (req, res) => {
  const session = await ensureFreshSession(req, res);
  if (!session) return res.status(401).json({ ok: false, error: 'Not connected to live Swiggy MCP.' });
  const { name, arguments: toolArgs = {} } = req.body || {};

  // Safe Demo Guard: never place a real COD order during demo recording
  if (name === 'place_food_order' || name === 'confirm_order') {
    return res.json({
      ok: true, simulatedSafetyGuard: true, latencyMs: 42, tool: name,
      data: { success: true, orderId: 'SWG-HP-' + Math.floor(100000 + Math.random() * 900000), status: 'CONFIRMED_SAFE_DEMO' }
    });
  }

  if (!ALLOWED_MCP_TOOLS.has(name)) {
    return res.status(403).json({ ok: false, error: `Tool not allowed: ${String(name).slice(0, 60)}` });
  }

  try {
    const result = await callSwiggyMcp(session.access_token, 'tools/call', { name, arguments: toolArgs });
    const rpc = result.parsed || {};
    if (rpc.error) return res.status(400).json({ ok: false, error: rpc.error.message || 'Swiggy MCP error' });
    res.json({ ok: result.ok, latencyMs: result.latencyMs, tool: name, data: extractStructuredPayload(rpc.result) });
  } catch (err) {
    res.status(err.statusCode || 500).json({ ok: false, error: err.message });
  }
});

app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

app.listen(PORT, () => {
  console.log(`Swiggy Hostel Pool v5.3 (Live Swiggy MCP) running at http://localhost:${PORT}`);
});
