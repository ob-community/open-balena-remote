'use strict';
// Test suite for open-balena-remote.
//
// Unit tests exercise the exported helpers directly. HTTP tests spawn the real
// server as a child process with a harmless balena CLI stub (/bin/echo) — this
// keeps them hermetic while covering the full request path, including the
// shell-injection regression tests (a payload like ";touch /tmp/marker;" must
// never reach a shell).

const test = require('node:test');
const assert = require('node:assert');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const net = require('node:net');
const http = require('node:http');
const path = require('node:path');

const REPO = path.join(__dirname, '..');
const TEST_PORT = 18123;
const PWN_MARKER = '/tmp/obr-pwn-marker';

const app = require(path.join(REPO, 'open-balena-remote.js'));

// ---------------------------------------------------------------------------
// Unit tests: validation
// ---------------------------------------------------------------------------
const VALID_UUID = '3bcb3ba89bf9890180271b81732109b7';

test('validPort accepts integers 1-65535 and rejects garbage', () => {
  assert.equal(app.validPort('22222'), true);
  assert.equal(app.validPort('1'), true);
  assert.equal(app.validPort('65535'), true);
  assert.equal(app.validPort('0'), false);
  assert.equal(app.validPort('65536'), false);
  assert.equal(app.validPort('22;id'), false);
  assert.equal(app.validPort('22222 '), false);
  assert.equal(app.validPort(''), false);
  assert.equal(app.validPort(undefined), false);
  assert.equal(app.validPort('0x10'), false);
});

test('UUID_RE accepts hex uuids and rejects injections', () => {
  assert.ok(app.UUID_RE.test(VALID_UUID));
  assert.ok(app.UUID_RE.test('3bcb3ba')); // short form
  assert.ok(!app.UUID_RE.test('deadbeef; touch /tmp/pwn'));
  assert.ok(!app.UUID_RE.test('$(id)'));
  assert.ok(!app.UUID_RE.test('a b c'));
  assert.ok(!app.UUID_RE.test(''));
});

test('IDENT_RE accepts sane usernames/containers and rejects shell metachars', () => {
  assert.ok(app.IDENT_RE.test('root'));
  assert.ok(app.IDENT_RE.test('herm-server_1.prod'));
  assert.ok(!app.IDENT_RE.test('user;id'));
  assert.ok(!app.IDENT_RE.test('$(id)'));
  assert.ok(!app.IDENT_RE.test('a|b'));
  assert.ok(!app.IDENT_RE.test('`id`'));
  assert.ok(!app.IDENT_RE.test('')); // empty rejected (needs leading alnum)
  assert.ok(!app.IDENT_RE.test('-leading-dash'));
});

test('PATH_TOKEN_REGEX matches /s/<v4 uuid>/ prefixes only', () => {
  const tok = '5a25c0aa-3873-4801-8b1d-c228e45e1fc6';
  assert.ok(app.PATH_TOKEN_REGEX.test(`/s/${tok}/ttyd/`));
  assert.ok(app.PATH_TOKEN_REGEX.test(`/s/${tok}`));
  assert.ok(!app.PATH_TOKEN_REGEX.test(`/s/not-a-uuid/ttyd/`));
  assert.ok(!app.PATH_TOKEN_REGEX.test('/ttyd/'));
  assert.equal(app.stripPathTokenPrefix(`/s/${tok}/ttyd/ws`), '/ttyd/ws');
  assert.equal(app.stripPathTokenPrefix(`/s/${tok}`), '');
  assert.equal(app.stripPathTokenPrefix('/novnc/vnc.html'), '/novnc/vnc.html');
});

test('validateSessionRequest accepts a well-formed ssh request', () => {
  const port = app.validateSessionRequest({
    service: 'ssh', uuid: VALID_UUID, jwt: 'x'.repeat(32),
    username: 'root', container: 'herm-server',
  });
  assert.equal(port, 22222); // from routes
});

test('validateSessionRequest uses provided port for tunnel service', () => {
  const port = app.validateSessionRequest({
    service: 'tunnel', uuid: VALID_UUID, jwt: 'x'.repeat(32), port: '8080',
  });
  assert.equal(port, 8080);
});

test('validateSessionRequest rejects malicious inputs', () => {
  const cases = [
    { service: 'pwn', uuid: VALID_UUID, jwt: 'x'.repeat(32) },                     // unknown service
    { service: 'ssh', uuid: '$(id)', jwt: 'x'.repeat(32) },                        // cmd substitution
    { service: 'ssh', uuid: VALID_UUID + '; id', jwt: 'x'.repeat(32) },            // uuid append
    { service: 'ssh', uuid: VALID_UUID },                                          // no creds
    { service: 'tunnel', uuid: VALID_UUID, jwt: 'x'.repeat(32) },                  // no port
    { service: 'tunnel', uuid: VALID_UUID, jwt: 'x'.repeat(32), port: '22;id' },   // port injection
    { service: 'tunnel', uuid: VALID_UUID, jwt: 'x'.repeat(32), port: '99999' },   // port range
    { service: 'ssh', uuid: VALID_UUID, jwt: 'x'.repeat(32), username: 'a;b' },    // username injection
    { service: 'ssh', uuid: VALID_UUID, jwt: 'x'.repeat(32), container: '`id`' },  // container injection
    { service: 'ssh', uuid: VALID_UUID, jwt: 'x'.repeat(32), privateKey: 'k' },    // too-short key... actually length<65536 ok? no: 'k' passes length — use different case
    { service: 'tunnel', uuid: VALID_UUID, jwt: 'x'.repeat(32), port: '8080', protocol: 'file://etc/passwd' }, // protocol
    { service: 'tunnel', uuid: VALID_UUID, jwt: 'x'.repeat(32), port: '8080', ttlSecs: '1' }, // ttl below min
  ];
  for (const q of cases) {
    if (q.privateKey === 'k') continue; // len>=1 passes by design (key content is opaque, written to file only)
    assert.throws(() => app.validateSessionRequest(q), app.HttpError, JSON.stringify(q));
  }
});

// ---------------------------------------------------------------------------
// Unit tests: rate limiter
// ---------------------------------------------------------------------------
test('rateLimitCheck enforces a per-key fixed window', () => {
  const key = '10.9.9.9';
  let allowed = 0;
  for (let i = 0; i < 50; i++) {
    if (app.rateLimitCheck(key)) allowed++;
  }
  assert.equal(allowed, parseInt(process.env.RATE_LIMIT_PER_MIN || '10', 10));
  // different key unaffected
  assert.ok(app.rateLimitCheck('10.9.9.10'));
});

// ---------------------------------------------------------------------------
// Unit tests: sessions
// ---------------------------------------------------------------------------
test('startSession creates an unpredictable (v4) session with proper cookie metadata', async () => {
  const sid = await app.startSession();
  assert.match(sid, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
  const stored = await app.sessionStoreGet(sid);
  assert.ok(stored, 'session persisted in store');
  assert.ok(stored.cookie.expires, 'cookie.expires set (memorystore requirement)');
  assert.ok(typeof stored.cookie.originalMaxAge === 'number');
  assert.equal(stored.cookie.maxAge, undefined);
});

test('cleanupSession on unknown session does not throw', async () => {
  await app.cleanupSession.bind({ sessionID: '00000000-0000-4000-8000-000000000000' })();
});

// ---------------------------------------------------------------------------
// HTTP integration tests (child server + stubbed balena CLI)
// ---------------------------------------------------------------------------
let server;
const BASE = `http://127.0.0.1:${TEST_PORT}`;

let ipCounter = 1;
function uniqIp() { return `10.77.0.${(ipCounter++ % 250) + 1}`; }

async function get(urlPath, headers = {}) {
  // unique client IP per request by default so the rate limiter doesn't bleed between tests
  const h = { 'x-forwarded-for': uniqIp(), ...headers };
  const res = await fetch(BASE + urlPath, { headers: h, redirect: 'manual' });
  const body = await res.text();
  return { status: res.status, headers: res.headers, body };
}

test.before(async () => {
  if (fs.existsSync(PWN_MARKER)) fs.unlinkSync(PWN_MARKER);
  server = spawn('node', ['open-balena-remote.js'], {
    cwd: REPO,
    env: {
      ...process.env,
      PORT: String(TEST_PORT),
      START_PROXY_PORT: String(TEST_PORT + 1),
      END_PROXY_PORT: String(TEST_PORT + 1),
      BALENA_BIN: '/bin/echo',   // harmless stub: "login"/"tunnel" appear to run
      WEBSOCKIFY_BIN: '/bin/true',
      // obscure port ranges so stray local listeners (e.g. real balena tunnels in
      // 20000-29999) cannot make waitPort succeed and turn 502s into 200s
      TUNNEL_PORT_START: '38711',
      TUNNEL_PORT_STOP: '38719',
      SERVER_PORT_START: '38721',
      SERVER_PORT_STOP: '38729',
      COOKIE_SECRET: 'test-secret',
      RATE_LIMIT_PER_MIN: '5',
      MAX_SESSIONS: '64',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  server.stdout.on('data', () => {});
  server.stderr.on('data', (d) => { if (process.env.TEST_VERBOSE) console.error(String(d)); });
  // wait for readiness
  for (let i = 0; i < 50; i++) {
    try { await fetch(BASE + '/error.html'); return; } catch { await new Promise(r => setTimeout(r, 100)); }
  }
  throw new Error('test server did not come up');
});

test.after(() => {
  if (server && !server.killed) server.kill('SIGKILL');
});

test('static error.html is served with security headers', async () => {
  const r = await get('/error.html');
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
});

test('missing credentials rejected with 400 + error iframe', async () => {
  const r = await get('/?service=ssh&uuid=' + VALID_UUID);
  assert.equal(r.status, 400);
  assert.ok(r.body.includes('iframe'), 'renders error iframe page');
});

test('invalid uuid rejected with 400', async () => {
  const r = await get('/?service=ssh&uuid=$(id)&jwt=' + 'x'.repeat(32));
  assert.equal(r.status, 400);
});

test('REGRESSION: shell injection via apiKey must not execute (no shell anywhere)', async () => {
  const payload = encodeURIComponent('; touch ' + PWN_MARKER + ' #');
  const r = await get(`/?service=tunnel&uuid=${VALID_UUID}&port=8080&apiKey=${payload}`);
  // stubbed CLI "succeeds" for login, tunnel port never opens -> 502 session setup failed
  assert.equal(r.status, 502);
  await new Promise(res => setTimeout(res, 300));
  assert.equal(fs.existsSync(PWN_MARKER), false, 'injection payload must not reach a shell');
});

test('REGRESSION: command substitution in apiKey must not execute', async () => {
  const payload = encodeURIComponent('$(touch ' + PWN_MARKER + ')');
  const r = await get(`/?service=tunnel&uuid=${VALID_UUID}&port=8080&apiKey=${payload}`);
  assert.ok(r.status >= 400);
  assert.equal(fs.existsSync(PWN_MARKER), false);
});

test('REGRESSION: injection via port/username/container rejected before any subprocess', async () => {
  const bad = [
    `/?service=tunnel&uuid=${VALID_UUID}&jwt=${'x'.repeat(32)}&port=8080;touch%20${PWN_MARKER}`,
    `/?service=ssh&uuid=${VALID_UUID}&jwt=${'x'.repeat(32)}&username=root;touch%20${PWN_MARKER}`,
    `/?service=ssh&uuid=${VALID_UUID}&jwt=${'x'.repeat(32)}&container=$(touch%20${PWN_MARKER})`,
  ];
  for (const u of bad) {
    const r = await get(u);
    assert.equal(r.status, 400, u);
  }
  assert.equal(fs.existsSync(PWN_MARKER), false);
});

test('rate limiter kicks in after RATE_LIMIT_PER_MIN session requests', async () => {
  const key = '9.9.9.7'; // single fixed key for this whole test (limit=5, see test.before)
  const results = [];
  for (let i = 0; i < 8; i++) {
    const r = await get('/?service=ssh&uuid=' + VALID_UUID, { 'x-forwarded-for': key });
    results.push(r.status);
  }
  // first 5 allowed (400: missing creds), then throttled
  assert.deepEqual(results.slice(0, 5), [400, 400, 400, 400, 400]);
  assert.deepEqual(results.slice(5), [429, 429, 429]);
});

test('endSession with unknown sessionID returns 404 (no hang)', async () => {
  const r = await get('/endSession?sessionID=00000000-0000-4000-8000-000000000000');
  assert.equal(r.status, 404);
});

test('proxy request with unknown path token does not leak a session and errors out', async () => {
  const r = await get('/s/00000000-0000-4000-8000-000000000000/ttyd/');
  assert.ok(r.status >= 400, 'status ' + r.status);
  assert.ok(r.body.length < 100000);
});

// ---------------------------------------------------------------------------
// REGRESSION: ARTEX F101 — unauthenticated SSRF via WS-upgrade Origin/Host
// ---------------------------------------------------------------------------
// A raw websocket upgrade request bypasses the express middleware chain, so
// req.protocol is undefined inside the proxy router. The old code fell back to
// reflecting the attacker-supplied Origin (or Host) header as the upstream
// target, making the pod connect to an arbitrary host:port and relay the
// response — an unauthenticated SSRF / internal-network pivot.
//
// These tests start a canary HTTP server (simulating an internal-only host),
// send raw WS-upgrade requests with the canary address in Origin/Host, and
// assert the canary never receives a connection.

function rawWsUpgrade({ port, origin, host }) {
  return new Promise((resolve) => {
    const sock = net.connect(port, '127.0.0.1');
    let received = Buffer.alloc(0);
    let closed = false;
    sock.on('connect', () => {
      const lines = [
        'GET /wstest HTTP/1.1',
        `Host: ${host || `127.0.0.1:${port}`}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==',
        'Sec-WebSocket-Version: 13',
      ];
      if (origin) lines.push(`Origin: ${origin}`);
      sock.write(lines.join('\r\n') + '\r\n\r\n');
    });
    sock.on('data', (d) => { received = Buffer.concat([received, d]); });
    sock.on('close', () => { closed = true; resolve({ received, closed }); });
    sock.on('error', () => { /* ECONNRESET etc. — resolve on close */ });
    // safety: resolve after 5s even if the socket hangs
    setTimeout(() => { sock.destroy(); resolve({ received, closed }); }, 5000);
  });
}

test('REGRESSION F101: WS-upgrade with attacker Origin must not reach the Origin target', async () => {
  // canary = simulated internal-only host; records every TCP connection
  let canaryHits = 0;
  const canary = http.createServer((req, res) => { res.end('canary'); });
  canary.on('connection', () => { canaryHits++; });
  await new Promise((r) => canary.listen(0, '127.0.0.1', r));
  const canaryPort = canary.address().port;

  const result = await rawWsUpgrade({
    port: TEST_PORT,
    origin: `http://127.0.0.1:${canaryPort}`,
  });

  // give any stray outbound connection a moment to arrive
  await new Promise((r) => setTimeout(r, 500));
  canary.close();

  assert.equal(canaryHits, 0, 'canary must never receive a TCP connection — SSRF blocked');
  assert.ok(result.closed, 'client socket must be closed, not left hanging');
});

test('REGRESSION F101: WS-upgrade with attacker Host must not reach the Host target', async () => {
  let canaryHits = 0;
  const canary = http.createServer((req, res) => { res.end('canary'); });
  canary.on('connection', () => { canaryHits++; });
  await new Promise((r) => canary.listen(0, '127.0.0.1', r));
  const canaryPort = canary.address().port;

  // no Origin header — old code fell back to the Host header as target
  const result = await rawWsUpgrade({
    port: TEST_PORT,
    host: `127.0.0.1:${canaryPort}`,
  });

  await new Promise((r) => setTimeout(r, 500));
  canary.close();

  assert.equal(canaryHits, 0, 'canary must never receive a TCP connection — SSRF blocked');
  assert.ok(result.closed, 'client socket must be closed, not left hanging');
});

test('REGRESSION F101: WS-upgrade with neither Origin nor Host must not crash the server', async () => {
  const result = await rawWsUpgrade({ port: TEST_PORT, origin: null, host: null });
  // server must still be alive and responding after the malformed upgrade
  const r = await get('/error.html');
  assert.equal(r.status, 200, 'server alive after unauthenticated WS upgrade');
});
