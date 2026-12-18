const express = require('express');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const MCP_URL = process.env.SWIGGY_MCP_URL || 'https://mcp.swiggy.com/food';
const MCP_PROTOCOL_VERSION = '2025-03-26';

// Stable encryption key so Render free-tier restarts don't invalidate browser cookies
const COOKIE_SECRET = crypto
  .createHash('sha256')
  .update(process.env.COOKIE_SECRET || 'swiggy-hostel-pool-fft2-cookie-key-v1')
  .digest();

app.set('trust proxy', 1);
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// In-memory store for active Hostel Pool rooms (shared across roommates during live demo)
const poolRooms = new Map();

// In-memory cache of active MCP session IDs per access token hash
const mcpSessions = new Map();

// ---------- Encryption Helpers for HTTP-Only Cookies ----------
function encryptPayload(obj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', COOKIE_SECRET, iv);
  const json = JSON.stringify(obj);
  const encrypted = Buffer.concat([cipher.update(json, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, encrypted]).toString('base64url');
}

function decryptPayload(token) {
  if (!token) return null;
  try {
    const raw = Buffer.from(token, 'base64url');
    const iv = raw.subarray(0, 12);
    const tag = raw.subarray(12, 28);
    const encrypted = raw.subarray(28);
    const decipher = crypto.createDecipheriv('aes-256-gcm', COOKIE_SECRET, iv);
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
    return JSON.parse(decrypted.toString('utf8'));
  } catch {
    return null;
  }
}

function cookieOptions(req, maxAgeMs) {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  return {
    httpOnly: true,
    secure: isHttps,
    sameSite: 'lax',
    maxAge: maxAgeMs,
    path: '/'
  };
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

// ---------- PKCE Helpers ----------
function base64Url(buf) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function generatePKCE() {
  const verifier = base64Url(crypto.randomBytes(32));
  const challenge = base64Url(crypto.createHash('sha256').update(verifier).digest());
  return { verifier, challenge };
}

// ---------- OAuth 2.1 Metadata Discovery (RFC 9728 + RFC 8414) ----------
async function fetchJsonSafe(url, opts = {}) {
  const res = await fetch(url, opts);
  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = null;
  }
  return { ok: res.ok, status: res.status, headers: res.headers, data, text };
}

async function discoverOAuthConfig() {
  const mcpOrigin = new URL(MCP_URL).origin;
  const mcpPath = new URL(MCP_URL).pathname.replace(/\/$/, '');

  let resourceMetadataUrl = null;

  // Step 1: Probe MCP endpoint to read WWW-Authenticate resource_metadata if present
  try {
    const probe = await fetch(MCP_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json, text/event-stream'
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: {},
          clientInfo: { name: 'swiggy-hostel-pool', version: '1.0.0' }
        }
      })
    });
    const wwwAuth = probe.headers.get('www-authenticate') || '';
    const match = wwwAuth.match(/resource_metadata="([^"]+)"/i);
    if (match && match[1]) {
      resourceMetadataUrl = match[1];
    }
  } catch {
    // Fallback to standard well-known URLs below
  }

  // Step 2: Protected Resource Metadata (RFC 9728)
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
        if (Array.isArray(r.data.scopes_supported)) {
          scopesSupported = r.data.scopes_supported;
        }
        break;
      }
    } catch {
      // try next candidate
    }
  }

  // Step 3: Authorization Server Metadata (RFC 8414)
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
    } catch {
      // try next
    }
  }

  if (!authMeta) {
    throw new Error('Could not discover Swiggy OAuth 2.1 metadata endpoints from ' + MCP_URL);
  }

  return {
    authorization_endpoint: authMeta.authorization_endpoint,
    token_endpoint: authMeta.token_endpoint,
    registration_endpoint: authMeta.registration_endpoint || null,
    scopes_supported: authMeta.scopes_supported || scopesSupported || []
  };
}

// ---------- Dynamic Client Registration (RFC 7591) ----------
async function registerOAuthClient(registrationEndpoint, redirectUri) {
  if (!registrationEndpoint) {
    throw new Error('Swiggy OAuth metadata did not expose a Dynamic Client Registration endpoint.');
  }

  const res = await fetchJsonSafe(registrationEndpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_name: 'Swiggy Hostel Pool (FFT 2.0 Prototype)',
      redirect_uris: [redirectUri],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none'
    })
  });

  if (!res.ok || !res.data || !res.data.client_id) {
    throw new Error(`Dynamic Client Registration failed (${res.status}): ${res.text.slice(0, 220)}`);
  }
  return res.data;
}

// ---------- Token Refresh ----------
async function ensureFreshSession(req, res) {
  const session = getSession(req);
  if (!session || !session.access_token) {
    return null;
  }

  const now = Date.now();
  const isExpiring = session.expires_at && now > session.expires_at - 60_000;

  if (isExpiring && session.refresh_token && session.token_endpoint && session.client_id) {
    try {
      const refreshBody = {
        grant_type: 'refresh_token',
        refresh_token: session.refresh_token,
        client_id: session.client_id
      };
      if (session.client_secret) refreshBody.client_secret = session.client_secret;

      const refreshRes = await fetchJsonSafe(session.token_endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(refreshBody)
      });

      if (refreshRes.ok && refreshRes.data && refreshRes.data.access_token) {
        const updated = {
          ...session,
          access_token: refreshRes.data.access_token,
          refresh_token: refreshRes.data.refresh_token || session.refresh_token,
          expires_at: Date.now() + (Number(refreshRes.data.expires_in || 3600) * 1000)
        };
        setSession(req, res, updated);
        return updated;
      }
    } catch {
      // Return current session and let MCP call report 401 if expired
    }
  }

  return session;
}

// ---------- Streamable HTTP JSON-RPC Client for Swiggy MCP ----------
function parseMcpHttpResponse(contentType, rawText) {
  if (!rawText || !rawText.trim()) return null;

  if (contentType && contentType.includes('text/event-stream')) {
    const events = rawText.split(/\r?\n\r?\n/);
    let lastJson = null;
    for (const block of events) {
      const dataLines = block
        .split(/\r?\n/)
        .filter((l) => l.startsWith('data:'))
        .map((l) => l.slice(5).trim());
      if (dataLines.length > 0) {
        const payload = dataLines.join('\n');
        try {
          const parsed = JSON.parse(payload);
          if (parsed && (parsed.result !== undefined || parsed.error !== undefined)) {
            lastJson = parsed;
          }
        } catch {
          // ignore non-JSON SSE heartbeat lines
        }
      }
    }
    return lastJson;
  }

  try {
    return JSON.parse(rawText);
  } catch {
    return { raw: rawText };
  }
}

function tokenKey(accessToken) {
  return crypto.createHash('sha256').update(accessToken).digest('hex').slice(0, 16);
}

async function rawMcpRequest(accessToken, rpcBody, mcpSessionId = null) {
  const headers = {
    'Content-Type': 'application/json',
    'Accept': 'application/json, text/event-stream',
    'Authorization': `Bearer ${accessToken}`
  };
  if (mcpSessionId) {
    headers['Mcp-Session-Id'] = mcpSessionId;
  }

  const startedAt = Date.now();
  const res = await fetch(MCP_URL, {
    method: 'POST',
    headers,
    body: JSON.stringify(rpcBody)
  });

  const latencyMs = Date.now() - startedAt;
  const contentType = res.headers.get('content-type') || '';
  const returnedSessionId = res.headers.get('mcp-session-id') || mcpSessionId;
  const rawText = await res.text();
  const parsed = parseMcpHttpResponse(contentType, rawText);

  return {
    ok: res.ok,
    status: res.status,
    latencyMs,
    sessionId: returnedSessionId,
    parsed,
    rawText
  };
}

async function ensureMcpInitialized(accessToken) {
  const key = tokenKey(accessToken);
  if (mcpSessions.has(key)) {
    return mcpSessions.get(key);
  }

  const initRes = await rawMcpRequest(accessToken, {
    jsonrpc: '2.0',
    id: Date.now(),
    method: 'initialize',
    params: {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: { name: 'swiggy-hostel-pool', version: '1.0.0' }
    }
  });

  if (!initRes.ok) {
    const err = new Error(`Swiggy MCP initialize failed (HTTP ${initRes.status}): ${initRes.rawText.slice(0, 220)}`);
    err.statusCode = initRes.status;
    throw err;
  }

  const sid = initRes.sessionId || null;

  // Send notifications/initialized (best effort)
  try {
    await rawMcpRequest(
      accessToken,
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      sid
    );
  } catch {
    // non-fatal
  }

  mcpSessions.set(key, sid);
  return sid;
}

function extractStructuredPayload(mcpResult) {
  if (!mcpResult) return null;
  if (mcpResult.structuredContent) return mcpResult.structuredContent;

  if (Array.isArray(mcpResult.content)) {
    for (const block of mcpResult.content) {
      if (block && block.type === 'text' && typeof block.text === 'string') {
        try {
          return JSON.parse(block.text);
        } catch {
          return { text: block.text };
        }
      }
    }
  }
  return mcpResult;
}

async function callSwiggyMcp(accessToken, method, params = {}) {
  let sid = await ensureMcpInitialized(accessToken);
  const rpcBody = {
    jsonrpc: '2.0',
    id: Date.now(),
    method,
    params
  };

  let res = await rawMcpRequest(accessToken, rpcBody, sid);

  // If MCP session expired (HTTP 404 or session error), re-initialize once
  if (res.status === 404 || (res.parsed && res.parsed.error && res.parsed.error.code === -32000)) {
    mcpSessions.delete(tokenKey(accessToken));
    sid = await ensureMcpInitialized(accessToken);
    res = await rawMcpRequest(accessToken, rpcBody, sid);
  }

  if (res.sessionId) {
    mcpSessions.set(tokenKey(accessToken), res.sessionId);
  }

  return res;
}

// =========================================================================
// API ROUTES
// =========================================================================

// Health check for Render
app.get('/api/health', (req, res) => {
  res.json({ ok: true, service: 'swiggy-hostel-pool', mcpEndpoint: MCP_URL, timestamp: new Date().toISOString() });
});

// Auth status
app.get('/api/auth/status', async (req, res) => {
  const session = await ensureFreshSession(req, res);
  if (!session) {
    return res.json({ connected: false, mcpEndpoint: MCP_URL });
  }
  res.json({
    connected: true,
    mcpEndpoint: MCP_URL,
    expiresAt: session.expires_at || null,
    connectedAt: session.connected_at || null,
    redirectUri: session.redirect_uri || null
  });
});

// Start OAuth 2.1 + PKCE flow
app.post('/api/oauth/start', async (req, res) => {
  try {
    const host = req.get('host') || '';
    const isLocal = host.startsWith('localhost') || host.startsWith('127.0.0.1');

    // Swiggy Builders Club auto-whitelists http://localhost redirect URIs for free prototyping.
    // On Render/cloud HTTPS, we use http://localhost:3000/callback + the Redirect-URL Paste flow.
    const defaultRedirect = isLocal
      ? `http://${host}/callback`
      : (process.env.SWIGGY_REDIRECT_URI || 'http://localhost:3000/callback');

    const redirectUri = (req.body && req.body.redirectUri) || defaultRedirect;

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
    const scopes = (meta.scopes_supported && meta.scopes_supported.length > 0)
      ? meta.scopes_supported.join(' ')
      : 'mcp:tools';
    authUrl.searchParams.set('scope', scopes);

    const pending = {
      state,
      verifier,
      redirect_uri: redirectUri,
      client_id: client.client_id,
      client_secret: client.client_secret || null,
      token_endpoint: meta.token_endpoint,
      created_at: Date.now()
    };

    res.cookie('swiggy_mcp_oauth_pending', encryptPayload(pending), cookieOptions(req, 15 * 60 * 1000));

    res.json({
      ok: true,
      authUrl: authUrl.toString(),
      redirectUri,
      needsManualPaste: !isLocal && redirectUri.includes('localhost'),
      clientId: client.client_id
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// Helper to finish token exchange from code + pending cookie
async function exchangeAuthorizationCode(req, res, code, incomingState) {
  const pending = decryptPayload(req.cookies.swiggy_mcp_oauth_pending);
  if (!pending) {
    throw new Error('OAuth session expired or missing. Please click "Connect Live Swiggy MCP" again.');
  }
  if (incomingState && pending.state && incomingState !== pending.state) {
    throw new Error('OAuth state mismatch. Please restart the login flow.');
  }

  const tokenPayload = {
    grant_type: 'authorization_code',
    code,
    redirect_uri: pending.redirect_uri,
    client_id: pending.client_id,
    code_verifier: pending.verifier
  };
  if (pending.client_secret) {
    tokenPayload.client_secret = pending.client_secret;
  }

  let tokenRes = await fetchJsonSafe(pending.token_endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(tokenPayload)
  });

  if (!tokenRes.ok) {
    const form = new URLSearchParams(tokenPayload);
    const fallbackRes = await fetchJsonSafe(pending.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString()
    });
    if (fallbackRes.ok) tokenRes = fallbackRes;
  }

  if (!tokenRes.ok || !tokenRes.data || !tokenRes.data.access_token) {
    throw new Error(`Token exchange failed (${tokenRes.status}): ${tokenRes.text.slice(0, 240)}`);
  }

  const session = {
    access_token: tokenRes.data.access_token,
    refresh_token: tokenRes.data.refresh_token || null,
    token_type: tokenRes.data.token_type || 'Bearer',
    expires_at: Date.now() + (Number(tokenRes.data.expires_in || 432000) * 1000),
    client_id: pending.client_id,
    client_secret: pending.client_secret,
    token_endpoint: pending.token_endpoint,
    redirect_uri: pending.redirect_uri,
    connected_at: new Date().toISOString()
  };

  setSession(req, res, session);
  res.clearCookie('swiggy_mcp_oauth_pending', { path: '/' });

  // Warm up MCP initialize handshake
  let initOk = true;
  let initWarning = null;
  try {
    await ensureMcpInitialized(session.access_token);
  } catch (e) {
    initOk = false;
    initWarning = e.message;
  }

  return { session, initOk, initWarning };
}

// Localhost automatic callback
app.get('/callback', async (req, res) => {
  try {
    const { code, state, error, error_description } = req.query;
    if (error) {
      return res.status(400).send(`Swiggy OAuth Error: ${error} - ${error_description || ''}`);
    }
    if (!code) {
      return res.status(400).send('Missing authorization code.');
    }
    await exchangeAuthorizationCode(req, res, String(code), state ? String(state) : null);
    res.redirect('/?connected=1');
  } catch (err) {
    res.status(500).send(`Failed to complete Swiggy login: ${err.message}`);
  }
});

// Cloud / Render Redirect-URL Paste completion endpoint
app.post('/api/oauth/complete', async (req, res) => {
  try {
    const rawInput = String((req.body && req.body.redirectUrl) || '').trim();
    if (!rawInput) {
      return res.status(400).json({ ok: false, error: 'Please paste the full localhost redirect URL or code.' });
    }

    let code = null;
    let state = null;

    if (rawInput.includes('://') || rawInput.includes('code=')) {
      const normalized = rawInput.includes('://') ? rawInput : `http://localhost:3000/callback?${rawInput.replace(/^\?/, '')}`;
      const parsed = new URL(normalized);
      code = parsed.searchParams.get('code');
      state = parsed.searchParams.get('state');
    } else {
      code = rawInput;
    }

    if (!code) {
      return res.status(400).json({ ok: false, error: 'Could not find ?code=... in the pasted URL.' });
    }

    const { session, initOk, initWarning } = await exchangeAuthorizationCode(req, res, code, state);
    res.json({
      ok: true,
      connected: true,
      expiresAt: session.expires_at,
      initOk,
      initWarning
    });
  } catch (err) {
    res.status(400).json({ ok: false, error: err.message });
  }
});

// Disconnect Swiggy MCP
app.post('/api/auth/logout', (req, res) => {
  const session = getSession(req);
  if (session && session.access_token) {
    mcpSessions.delete(tokenKey(session.access_token));
  }
  clearSession(req, res);
  res.json({ ok: true });
});

// List available live Swiggy MCP tools
app.get('/api/mcp/tools', async (req, res) => {
  const session = await ensureFreshSession(req, res);
  if (!session) {
    return res.status(401).json({ ok: false, error: 'Not connected to Swiggy MCP.' });
  }
  try {
    const result = await callSwiggyMcp(session.access_token, 'tools/list', {});
    res.json({
      ok: result.ok,
      latencyMs: result.latencyMs,
      rpcResponse: result.parsed,
      tools: (result.parsed && result.parsed.result && result.parsed.result.tools) || []
    });
  } catch (err) {
    res.status(err.statusCode || 500).json({ ok: false, error: err.message });
  }
});

// Invoke any Swiggy Food MCP tool safely
app.post('/api/mcp/call', async (req, res) => {
  const session = await ensureFreshSession(req, res);
  if (!session) {
    return res.status(401).json({ ok: false, error: 'Not connected to Swiggy MCP.' });
  }

  const { name, arguments: toolArgs = {}, allowLiveOrder = false } = req.body || {};
  if (!name || typeof name !== 'string') {
    return res.status(400).json({ ok: false, error: 'Missing MCP tool name.' });
  }

  // Safety Guard: Prevent accidental real COD food orders during demo videos
  if ((name === 'place_food_order' || name === 'confirm_order') && !allowLiveOrder) {
    return res.json({
      ok: true,
      simulatedSafetyGuard: true,
      latencyMs: 42,
      tool: name,
      requestArgs: toolArgs,
      data: {
        success: true,
        demoMode: true,
        orderId: 'SWG-HP-' + Math.floor(100000 + Math.random() * 900000),
        status: 'BATCH_CONFIRMED_DEMO',
        message: 'Safe Demo Guard intercepted live place_food_order so no real COD order was placed.'
      }
    });
  }

  try {
    const result = await callSwiggyMcp(session.access_token, 'tools/call', {
      name,
      arguments: toolArgs
    });

    const rpc = result.parsed || {};
    if (rpc.error) {
      return res.status(result.status >= 400 ? result.status : 400).json({
        ok: false,
        latencyMs: result.latencyMs,
        tool: name,
        requestArgs: toolArgs,
        rpcError: rpc.error,
        error: rpc.error.message || 'Swiggy MCP JSON-RPC error'
      });
    }

    const structured = extractStructuredPayload(rpc.result);
    res.json({
      ok: result.ok && !(rpc.result && rpc.result.isError),
      latencyMs: result.latencyMs,
      tool: name,
      requestArgs: toolArgs,
      data: structured,
      rawResult: rpc.result
    });
  } catch (err) {
    res.status(err.statusCode || 500).json({ ok: false, error: err.message });
  }
});

// ---------- Lightweight Shared Hostel Pool Room API (for Multi-Phone Live Demos!) ----------
app.post('/api/pools', (req, res) => {
  const code = 'HP-' + Math.random().toString(36).substring(2, 6).toUpperCase();
  const room = {
    code,
    hostel: (req.body && req.body.hostel) || 'Hostel Block B • Main Gate',
    restaurant: (req.body && req.body.restaurant) || null,
    addressId: (req.body && req.body.addressId) || null,
    closesAt: Date.now() + 12 * 60 * 1000,
    items: (req.body && req.body.items) || [],
    createdAt: Date.now()
  };
  poolRooms.set(code, room);
  res.json({ ok: true, room });
});

app.get('/api/pools/:code', (req, res) => {
  const room = poolRooms.get(String(req.params.code).toUpperCase());
  if (!room) return res.status(404).json({ ok: false, error: 'Pool room not found.' });
  res.json({ ok: true, room });
});

app.post('/api/pools/:code/items', (req, res) => {
  const code = String(req.params.code).toUpperCase();
  const room = poolRooms.get(code);
  if (!room) return res.status(404).json({ ok: false, error: 'Pool room not found.' });
  const item = req.body;
  if (!item || !item.id || !item.name) {
    return res.status(400).json({ ok: false, error: 'Invalid item.' });
  }
  room.items.push(item);
  res.json({ ok: true, room });
});

// Fallback to SPA index.html
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Swiggy Hostel Pool server listening on port ${PORT} -> MCP: ${MCP_URL}`);
});
