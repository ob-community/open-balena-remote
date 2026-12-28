// TO DO: replace balena-cli with direct https proxy
//
// Fork changes (upstream: ob-community/open-balena-remote): single-hostname operation
// behind a reverse proxy. Sessions are multiplexed via a random /s/<token>/ path prefix
// instead of client-facing proxy ports (10000-10009 remain pod-internal). See README.
//
// Security model (2026-08 hardening, see SECURITY-REVIEW.md):
// - the initial handler is UNAUTHENTICATED by design; the caller must present a valid
//   balena apiKey or JWT (they are the credential). Everything else is rejected.
// - all external child processes are spawned with explicit ARGV arrays — never through
//   a shell — and every query parameter is validated before use.
// - per-IP rate limiting + global session cap mitigate brute force / resource abuse.

const express = require("express");
const URLSearchParams = require("url").URLSearchParams;
const cookieParser = require("cookie-parser");
const { spawn, execFileSync } = require("child_process");
const { createHash } = require("crypto");
const { createProxyMiddleware } = require("http-proxy-middleware");
const portfinder = require("portfinder");
const schedule = require("node-schedule");
const session = require("express-session");
const MemoryStore = require("memorystore")(session)
const util = require("util")
const uuid = require("uuid");
const waitPort = require("wait-port");
const fs = require('fs');
require('dotenv').config()

const DEBUG = false;

// port and host that base instance listens on (overridable for tests)
const PORT = parseInt(process.env.PORT || "10000", 10);
const HOST = "0.0.0.0";
const START_PROXY_PORT = parseInt(process.env.START_PROXY_PORT || "10001", 10);
const END_PROXY_PORT = parseInt(process.env.END_PROXY_PORT || "10009", 10);
// child-process port ranges (overridable for tests / constrained environments)
const TUNNEL_PORT_START = parseInt(process.env.TUNNEL_PORT_START || "20000", 10);
const TUNNEL_PORT_STOP = parseInt(process.env.TUNNEL_PORT_STOP || "29999", 10);
const SERVER_PORT_START = parseInt(process.env.SERVER_PORT_START || "30000", 10);
const SERVER_PORT_STOP = parseInt(process.env.SERVER_PORT_STOP || "39999", 10);
// balena CLI binary; overridable so tests can substitute a harmless stub
const BALENA_BIN = process.env.BALENA_BIN || "/usr/bin/balena";
// websockify binary
const WEBSOCKIFY_BIN = process.env.WEBSOCKIFY_BIN || "/usr/local/bin/websockify";
// rate limit (session creations) per client IP per minute, and global session cap
const RATE_LIMIT_PER_MIN = parseInt(process.env.RATE_LIMIT_PER_MIN || "10", 10);
const MAX_SESSIONS = parseInt(process.env.MAX_SESSIONS || "64", 10);

// session cookie signing secret. The deployment must supply a strong random value via
// COOKIE_SECRET; if unset we generate a random one for this process (sessions are
// in-memory, so a per-boot secret breaks nothing) and warn loudly.
const COOKIE_SECRET = process.env.COOKIE_SECRET || (() => {
  console.warn("WARNING: COOKIE_SECRET not set — using an ephemeral random secret (all sessions invalidate on restart). Set the env variable!");
  return uuid.v4() + uuid.v4();
})();
const COOKIE_PREFIX = "remote.";
const ERROR_PATH = "/error.html";

// ---------------------------------------------------------------------------
// Input validation — every query parameter consumed below has a whitelist.
// ---------------------------------------------------------------------------
const UUID_RE = /^[0-9a-f]{7,62}$/i;              // balena device uuid (short or full, hex)
const IDENT_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/; // usernames, container names
const SESSION_DIR_RE = /^\/tmp\/[0-9a-f-]{10,60}$/;

function validPort(p) {
  if (typeof p !== "number" && typeof p !== "string") return false;
  const s = String(p); // strict: no trim — query params must be exact
  if (!/^[0-9]+$/.test(s)) return false; // digits only — no hex/sign/whitespace tricks
  const n = parseInt(s, 10);
  return n >= 1 && n <= 65535;
}

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function validateSessionRequest(query) {
  if (!query.service || !routes[query.service]) {
    throw new HttpError(400, "Unknown service");
  }
  if (!query.uuid || !UUID_RE.test(query.uuid)) {
    throw new HttpError(400, "Invalid device uuid");
  }
  if (!query.jwt && !query.apiKey) {
    throw new HttpError(400, "At least one of jwt or apiKey must be specified");
  }
  if (query.apiKey != null && (typeof query.apiKey !== "string" || query.apiKey.length < 8 || query.apiKey.length > 4096)) {
    throw new HttpError(400, "Invalid apiKey");
  }
  if (query.jwt != null && (typeof query.jwt !== "string" || query.jwt.length < 8 || query.jwt.length > 8192)) {
    throw new HttpError(400, "Invalid jwt");
  }
  const remotePort = routes[query.service].remotePort ? routes[query.service].remotePort : query.port;
  if (!remotePort || !validPort(remotePort)) {
    throw new HttpError(400, "Port must be a valid integer between 1 and 65535");
  }
  if (query.username && !IDENT_RE.test(query.username)) {
    throw new HttpError(400, "Invalid username");
  }
  if (query.container && !IDENT_RE.test(query.container)) {
    throw new HttpError(400, "Invalid container name");
  }
  if (query.privateKey != null && (typeof query.privateKey !== "string" || query.privateKey.length > 65536)) {
    throw new HttpError(400, "Invalid privateKey");
  }
  if (query.protocol && !/^(https?)$/.test(query.protocol)) {
    throw new HttpError(400, "Invalid protocol");
  }
  if (query.ttlSecs != null && query.ttlSecs !== "" && !(Number.isInteger(parseInt(query.ttlSecs, 10)) && parseInt(query.ttlSecs, 10) >= 60 && parseInt(query.ttlSecs, 10) <= 86400)) {
    throw new HttpError(400, "Invalid ttlSecs (60..86400)");
  }
  return remotePort;
}

// ---------------------------------------------------------------------------
// Rate limiting — fixed window per client IP (no external dependencies).
// ---------------------------------------------------------------------------
const rateBuckets = new Map(); // ip -> { windowStart, count }
function rateLimitKey(req) {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.length > 0) return fwd.split(",")[0].trim();
  return req.socket.remoteAddress || "unknown";
}
function rateLimitCheck(ip) {
  const now = Date.now();
  let bucket = rateBuckets.get(ip);
  if (!bucket || now - bucket.windowStart >= 60 * 1000) {
    bucket = { windowStart: now, count: 0 };
    rateBuckets.set(ip, bucket);
    if (rateBuckets.size > 10000) rateBuckets.clear(); // crude memory guard
  }
  bucket.count += 1;
  return bucket.count <= RATE_LIMIT_PER_MIN;
}
setInterval(() => {
  const cutoff = Date.now() - 2 * 60 * 1000;
  for (const [ip, bucket] of rateBuckets) {
    if (bucket.windowStart < cutoff) rateBuckets.delete(ip);
  }
}, 5 * 60 * 1000).unref();

const routes = {
  "tunnel": {
    "route": "protocol://127.0.0.1:tunnel",
  },
  "vnc": {
    "remotePort": 5900,
    "serverCmd": "websockify",
    "serverPath": "/novnc/vnc.html?autoconnect=true&reconnect=true&reconnect_delay=10",
    "route": "http://127.0.0.1:server",
  },
  "ssh": {
    "remotePort": 22222,
    "serverPath": "/ttyd/?arg=port&arg=uuid&arg=container&arg=username&arg=sessionDir",
    "route": "http://127.0.0.1:7681",
  },
}

const sessionStore = new MemoryStore({
  checkPeriod: 24 * 60 * 60 * 1000, // prune expired sessions every 24h
});
const sessionStoreAll = util.promisify(sessionStore.all.bind(sessionStore));
const sessionStoreSet = util.promisify(sessionStore.set.bind(sessionStore));
const sessionStoreGet = util.promisify(sessionStore.get.bind(sessionStore));
const sessionStoreDestroy = util.promisify(sessionStore.destroy.bind(sessionStore));

const sessionParams = {
  secret: COOKIE_SECRET,
  saveUninitialized: false,
  cookie: {path: "/", httpOnly: true, secure: process.env.HOST_MODE === "secure", sameSite: "None", signed: true, maxAge: 6 * 60 * 60 * 1000}, // six hour session max
  resave: false,
  store: sessionStore,
  unset: "destroy",
}

var expressServers = {};
var scheduledCleanups = {};
// single-hostname session multiplexing: random per-session path token -> sessionID
var pathTokenIndex = {};
const PATH_TOKEN_REGEX = /^\/s\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(\/|$)/i;
function stripPathTokenPrefix(path) {
  return path.replace(/^\/s\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i, "");
}

// On initial call, open VPN tunnel to device, start server if necessary, set session variables and redirect
async function initialRequestHandler (req, res, next) {
  switch (req._parsedUrl.pathname) {
    case "/endSession":
      if (req.query.sessionID && await sessionStoreGet(req.query.sessionID)) {
        if (DEBUG) console.log("Received request to delete session: " + req.query.sessionID);
        cleanupSession.bind({"sessionID": req.query.sessionID})();
        res.sendStatus(200).end();
      } else {
        // unknown session: don't hang the request
        res.sendStatus(404).end();
      }
      break;
    default:
      if (routes[req.query.service]) {
        var sessionID;
        try {
          if (!rateLimitCheck(rateLimitKey(req))) {
            throw new HttpError(429, "Rate limit exceeded, try again later");
          }
          // global session cap (protects tunnel ports 20000-39999, /tmp, process table)
          var activeSessions = Object.keys(await sessionStoreAll());
          if (activeSessions.length >= MAX_SESSIONS) {
            throw new HttpError(429, "Session limit reached, try again later");
          }

          // validate ALL inputs before doing anything with them
          var remotePort = validateSessionRequest(req.query);

          // create new session in session store
          sessionID = await startSession();
          // set active service
          var sessionData = { activeService: req.query.service };
          await updateSession(sessionID, sessionData);
          // determine proxy port to use
          sessionData.proxyPort = await getProxyPort(req.signedCookies);
          if (DEBUG) console.log("Setting proxy port to: " + sessionData.proxyPort);
          // assign random path token for single-hostname multiplexing (no client-facing proxy port in iframe URL)
          sessionData.pathToken = uuid.v4();
          pathTokenIndex[sessionData.pathToken] = sessionID;
          await updateSession(sessionID, sessionData);
          // create unique session directory to hold balena token for this session
          sessionData.sessionDir = "/tmp/" + uuid.v1();
          if (!(fs.existsSync(sessionData.sessionDir))) {
              fs.mkdirSync(sessionData.sessionDir);
          }
          if (req.query.jwt) {
            // save provided JWT to session folder
            fs.writeFileSync(`${sessionData.sessionDir}/token`, req.query.jwt);
          } else {
            // otherwise log in to openbalena using apiKey to get jwt (argv array — no shell)
            await runForeground([BALENA_BIN, "login", "--token", req.query.apiKey], {
              BALENARC_DATA_DIRECTORY: sessionData.sessionDir
            });
          }
          // open vpn tunnel via balena-cli (argv array — no shell)
          sessionData.tunnel = { port: await portfinder.getPortPromise({ port: TUNNEL_PORT_START, stopPort: TUNNEL_PORT_STOP }) };
          sessionData.tunnel.pid = await runBackground([BALENA_BIN, "tunnel", req.query.uuid, "-p", `${remotePort}:127.0.0.1:${sessionData.tunnel.port}`], {
            BALENARC_DATA_DIRECTORY: sessionData.sessionDir
          });
          await updateSession(sessionID, sessionData);
          var portOpen = await waitPort({ host: "127.0.0.1", port: sessionData.tunnel.port, timeout: 10 * 1000 });
          if (!portOpen || !portOpen.open) { throw new HttpError(502, "Unable to open VPN tunnel"); }; // waitPort returns {open}, not a boolean
          if (DEBUG) console.log("Opened VPN tunnel from 127.0.0.1:" + sessionData.tunnel.port + " to remote device " + req.query.uuid + ":" + remotePort + " with PID " + sessionData.tunnel.pid);
          var redirect = req.protocol + "://" + req.headers.host.split(":")[0] + "/s/" + sessionData.pathToken;
          // if necessary to start custom server to faciltate request, do so
          if (routes[req.query.service].serverCmd === "websockify") {
            sessionData.server = { port: await portfinder.getPortPromise({ port: SERVER_PORT_START, stopPort: SERVER_PORT_STOP }) };
            sessionData.server.pid = await runBackground([WEBSOCKIFY_BIN, "--web", "/usr/share/novnc_root", String(sessionData.server.port), `127.0.0.1:${sessionData.tunnel.port}`], {});
            await updateSession(sessionID, sessionData);
            portOpen = await waitPort({host: "127.0.0.1", port: sessionData.server.port, timeout: 10 * 1000});
            if (!portOpen || !portOpen.open) { throw new HttpError(502, "Unable to start server"); };
            if (DEBUG) console.log("Started server at 127.0.0.1:" + sessionData.server.port + " with PID " + sessionData.server.pid);
          }
          // if routing via server instead of directly to target, generate route path using serverPath
          if (routes[req.query.service].serverPath) {
            redirect += routes[req.query.service].serverPath.replace(/port|uuid|container|username|sessionDir/gi, function(matched){
              // replace port with server port first (if specified), then tunnel port if no server
              return (req.query[matched] ? encodeURIComponent(req.query[matched]) : (sessionData.server ? sessionData.server[matched] : sessionData.tunnel[matched])) || sessionData[matched] || "";
            });
            // save private key to session directory if provided
            if (req.query.privateKey) {
              fs.writeFileSync(`${sessionData.sessionDir}/privateKey`, req.query.privateKey);
              fs.chmodSync(`${sessionData.sessionDir}/privateKey`, "0600");
            }
          // otherwise just pass on path based on url provided with initial request to remote
          } else {
            // save protocol (if provided) in session
            if (req.query.protocol) {
              sessionData.protocol = req.query.protocol;
              await updateSession(sessionID, sessionData);
            }
            ["service", "apiKey", "uuid", "container", "port", "protocol"].forEach(item => delete req.query[item]);
            redirect += req._parsedUrl.pathname + "?" + (new URLSearchParams(req.query)).toString();
          }
          var cookieParams = JSON.parse(JSON.stringify(sessionParams.cookie));
          // override cookie / session expiry if ttlSecs provided
          if (req.query.ttlSecs) {
            cookieParams.maxAge = parseInt(req.query.ttlSecs, 10) * 1000;
          }
          // set cookie with new session ID
          res.cookie(COOKIE_PREFIX + sessionData.proxyPort, sessionID, cookieParams);
          // schedule cleanup of session
          var scheduledCleanupDate = new Date((new Date()).getTime() + cookieParams.maxAge).toISOString();
          if (DEBUG) console.log("Scheduling session cleanup for: " + scheduledCleanupDate);
          scheduledCleanups[sessionID] = schedule.scheduleJob(scheduledCleanupDate, cleanupSession.bind({"sessionID": sessionID}));
          // finally, redirect!
          if (DEBUG) console.log("Redirecting to path: " + redirect);
          res.set("Cache-Control", "no-store");
          res.render("iframe", { iframe_source: redirect, sessionID: sessionID });
        } catch (err) {
          // clean up any half-created session artifacts before surfacing the error
          if (sessionID) {
            try { cleanupSession.bind({"sessionID": sessionID})(); } catch (e) { if (DEBUG) console.log(e); }
          }
          // pass error to error response handler downstream
          next(err instanceof HttpError ? err : new HttpError(502, "Session setup failed"));
        }
      } else {
        next();
      }
  }
}

const proxyMiddlewareConfig = {
  target: "",
  changeOrigin: true,
  secure: false,
  ws: true,
  router: async (req) => {
    if (DEBUG) console.log("Received proxy request at " + ( req.protocol ? req.protocol : "ws" ) + "://" + req.rawHeaders[(req.rawHeaders.indexOf("host") !== -1 ? req.rawHeaders.indexOf("host") : req.rawHeaders.indexOf("Host")) + 1] + req.url);
    // resolve session via single-host path token (/s/<token>/...) when present; this is
    // authoritative (works for both proxied HTTP and websocket upgrades, no port in Host header)
    var pathTokenMatch = (req.url || "").match(PATH_TOKEN_REGEX);
    if (pathTokenMatch) {
      var pathTokenSessionID = pathTokenIndex[pathTokenMatch[1]];
      var pathTokenSession = pathTokenSessionID ? await sessionStoreGet(pathTokenSessionID) : null;
      if (DEBUG) console.log("Resolving session via path token " + pathTokenMatch[1] + " -> " + pathTokenSessionID);
      // NOTE: do NOT overwrite req.session here — express-session >= 1.18 re-reads
      // req.session.cookie.expires at header-write time (on-headers) and crashes
      // with an uncaught TypeError if it's replaced by a plain object. Use a
      // dedicated property for the proxy session data instead.
      req.proxySession = { data: pathTokenSession ? pathTokenSession.data : null };
    }
    // if no session tied to request (websocket), get session data from memorystore using http headers
    if (!req.proxySession) {
      req.proxySession = { data: await getSessionData(req.rawHeaders) };
    }
    if (!req.proxySession.data) {
      if (req.protocol) {
        throw "Proxy called without a valid session";
      } else {
        // Raw websocket upgrade without a valid session. http-proxy-middleware's
        // upgrade handler (handleUpgrade) has no try/catch around the router —
        // throwing here would surface as an unhandled promise rejection and crash
        // the process (Node >=15 default --unhandled-rejections=throw). Return a
        // hardcoded black-hole target instead: the outbound connection to
        // 127.0.0.1:1 is refused instantly (port 1 is privileged and the container
        // runs as non-root, so nothing can listen on it) and http-proxy closes the
        // client socket via its default error handler.
        // CRITICAL: never reflect attacker-supplied Origin/Host headers here —
        // that was an unauthenticated SSRF into the pod's network, letting an
        // external attacker pivot to internal-only hosts (ARTEX finding F101,
        // task 14). The previous onProxyReqWs "downgrade" did not prevent it:
        // http-proxy establishes the outbound TCP connection before proxyReqWs
        // fires, so the SSRF had already happened at the network level.
        return "http://127.0.0.1:1";
      }
    }
    if (DEBUG) console.log("Proxy called with session data loaded:" + util.inspect(req.proxySession.data));
    var route = routes[req.proxySession.data.activeService].route;
    // include protocol as needed
    route = route.replace(/protocol/gi, (matched) => {
      return req.proxySession.data[matched];
    });
    // include tunnel or server port as needed
    route = route.replace(/tunnel|server/gi, (matched) => {
      return req.proxySession.data[matched] ? req.proxySession.data[matched].port : "";
    });
    // finally, route!
    if (DEBUG) console.log("Proxing request to server " + route);
    return route;
  },
  onProxyReq: (proxyReq, req, res, options) => {
    // strip the single-host path token prefix so the target sees its native path
    proxyReq.path = stripPathTokenPrefix(proxyReq.path);
  },
  onProxyReqWs: (proxyReq, req, socket, options, head) => {
    // strip the single-host path token prefix so the target sees its native path
    proxyReq.path = stripPathTokenPrefix(proxyReq.path);
    if (!req.proxySession || !req.proxySession.data) {
      // downgrade to HTTP request to be subsequently killed
      proxyReq.path = "";
      proxyReq.removeHeader("Upgrade");
      proxyReq.setHeader("Connection", "close");
    }
  }
};

async function errorResponseHandler (err, req, res, next) {
  if (DEBUG) console.log(err);
  res.status(err && err.status ? err.status : 500);
  res.set("Cache-Control", "no-store");
  res.render("iframe", { iframe_source: ERROR_PATH, sessionID: "" });
}

// ---------------------------------------------------------------------------
// Child-process helpers. SECURITY: never invoke a shell; commands and all
// arguments are passed as an explicit ARGV array. Parameters were validated
// upstream (see validateSessionRequest).
// ---------------------------------------------------------------------------
function mergeEnv(envs) {
  return { ...process.env, ...envs };
}

async function runForeground(argv, envs) {
  if (DEBUG) console.log("Executing (foreground): " + argv.join(" ").replace(/(--token\s+)\S+/, "$1<redacted>"));
  try {
    return execFileSync(argv[0], argv.slice(1), { env: mergeEnv(envs) });
  } catch (err) {
    throw new HttpError(502, `Command failed: ${argv[0]}`);
  }
}

async function runBackground(argv, envs) {
  if (DEBUG) console.log("Executing (background): " + argv.join(" "));
  var child = spawn(argv[0], argv.slice(1), { env: mergeEnv(envs) });
  if (DEBUG) {
    child.stdout.on('data', (data) => { console.log('stdout: ' + data) });
    child.stderr.on('data', (data) => { console.log('stderr: ' + data) });
  }
  child.on("close", cleanupPid.bind(child));
  return child.pid;
}

async function killPid(pid) {
  if (!pid || !Number.isInteger(pid)) return; // defensive: nothing to kill
  try {
    execFileSync("kill", ["-9", String(pid)], { env: process.env, stdio: ["ignore", "ignore", "ignore"] });
  } catch (err) {
    if (DEBUG) console.log(`kill ${pid}: already gone`);
  }
}

// Helper function to get session data from request headers (needed for websocket connections)
async function getSessionData(reqHeaders) {
  var cookies = {};
  var cookieHeaderIdx = reqHeaders.indexOf("cookie") !== -1 ? reqHeaders.indexOf("cookie") : reqHeaders.indexOf("Cookie");
  decodeURIComponent(reqHeaders[cookieHeaderIdx + 1]).split(';').forEach(function(cookie) {
    var parts = cookie.match(/(.*?)=(.*)$/)
    if (parts) { cookies[ parts[1].trim() ] = (parts[2] || '').trim() };
  });
  // parse port from headers
  var hostHeaderIdx = reqHeaders.indexOf("host") !== -1 ? reqHeaders.indexOf("host") : reqHeaders.indexOf("Host");
  var host = reqHeaders[hostHeaderIdx + 1];
  var port = host.includes(":") ? host.split(":")[1] : PORT;
  // decrypt cookie being used by current server into session ID
  var sessionID = cookieParser.signedCookie(cookies[COOKIE_PREFIX + port], sessionParams.secret);
  // load session data from memory store
  if (DEBUG) console.log("Decoding memory store from websocket request with SID " + sessionID);
  var session = await sessionStoreGet(sessionID);
  if (session) {
    return session.data;
  } else {
    return null;
  }
}

// Helper function to get next proxy port
async function getProxyPort(cookies) {
  var cookiesArr = [];
  // get port # and expiry date for each currently used cookie (session)
  for (let cookieName of Object.keys(cookies)) {
    var port = cookieName.split(".")[1];
    var session = await sessionStoreGet(cookies[cookieName]);
    if (session) {
      cookiesArr.push({ sessionID: cookies[cookieName], port: parseInt(port), expires: new Date(session.cookie.expires) });
    }
  }
  if (DEBUG) console.log("Finding next available port using detected active sessions: " + util.inspect(cookiesArr));
  // always use base port if available, otherwise remove it from the list
  if (!cookiesArr.find(x => x.port == PORT)) {
    return PORT;
  } else {
    cookiesArr = cookiesArr.filter(x => x.port != PORT);
  }
  // otherwise find lowest open port in range
  for (var i = START_PROXY_PORT; i <= END_PROXY_PORT; i++) {
    if (!cookiesArr.find(x => x.port == i)) {
      return i;
    }
  }
  // otherwise find the soonest expiring port, kill old session and reuse it
  cookiesArr.sort((a, b) => a.expires - b.expires);
  cleanupSession.bind({"sessionID": cookiesArr[0].sessionID})();
  return cookiesArr[0].port;
}

// Helper function to manually start a session and save it in memorystore
async function startSession() {
  // generate sessionID — v4 (random): v1 is time/MAC-based and predictable
  var sessionID = uuid.v4();
  var newCookie = JSON.parse(JSON.stringify(sessionParams.cookie));
  // populate originalMaxAge and expires which are needed by memorystore, remove maxAge
  newCookie.originalMaxAge = newCookie.maxAge;
  newCookie.expires = new Date((new Date()).getTime() + sessionParams.cookie.maxAge).toISOString();
  delete newCookie.maxAge;
  // save session in memorystore
  await sessionStoreSet(sessionID, { cookie: newCookie, data: {} });
  return sessionID;
}

// Helper function to update a session in memorystore
async function updateSession(sessionID, sessionData) {
  var session = await sessionStoreGet(sessionID);
  session.data = sessionData;
  await sessionStoreSet(sessionID, session);
}

// Helper function to start a new express / proxy server
async function startProxy(proxyPort, initialHandler) {
  var newApp = express();
  // clone params per server — do not mutate the shared object (cookie name differs per port)
  var proxySessionParams = { ...sessionParams, cookie: { ...sessionParams.cookie } }; // keep store ref — JSON clone would drop it
  // set appropriate prefix for session cookie based on port
  proxySessionParams.name = COOKIE_PREFIX + proxyPort;
  newApp.set("trust proxy", 1);
  newApp.set("view engine", "pug");
  // baseline security headers (iframe embedding by the admin UI stays possible by design)
  newApp.use((req, res, next) => {
    res.setHeader("Referrer-Policy", "no-referrer"); // session URLs carry tokens/jwts
    res.setHeader("X-Content-Type-Options", "nosniff");
    next();
  });
  newApp.use(session(proxySessionParams));
  newApp.use(cookieParser(COOKIE_SECRET));
  newApp.use(express.static("html"));
  // only include initial request handler in base instance
  if (initialHandler === true) {
    newApp.use(initialRequestHandler);
  }
  newApp.use(createProxyMiddleware(proxyMiddlewareConfig));
  newApp.use(errorResponseHandler);

  var newServer = newApp.listen(proxyPort, HOST, () => {
    // add server to global object to allow subsequent access
    expressServers[newServer.address().port] = newServer;
  });
  // wait for proxy server to come online
  await waitPort({host: "127.0.0.1", port: proxyPort});
}

// Helper function to cleanup when PID is terminated
async function cleanupPid() {
  try {
    if (DEBUG) console.log("Cleaning up after termination of PID: " + this.pid);
    var sessions = await sessionStoreAll();
    if (DEBUG) console.log("Found open sessions: " + util.inspect(sessions));
    Object.keys(sessions).forEach(sessionID => {
      var sessionData = sessions[sessionID].data;
      if (sessionData && ((sessionData.tunnel && sessionData.tunnel.pid == this.pid) || (sessionData.server && sessionData.server.pid == this.pid))) {
        cleanupSession.bind({"sessionID": sessionID})();
      }
    })
} catch (error) {
    console.log(error);
  }
}

// Helper function to cleanup when session is terminated
async function cleanupSession() {
  try {
    if (DEBUG) console.log("Cleaning up session ID: " + this.sessionID);
    var session = await sessionStoreGet(this.sessionID);
    if (session) {
      var sessionData = session.data;
      // remove single-host path token index entry
      if (sessionData && sessionData.pathToken && pathTokenIndex[sessionData.pathToken]) {
        delete pathTokenIndex[sessionData.pathToken];
      }
      // kill tunnel and server processes; ignore errors on killing (aready killed)
      if (sessionData && sessionData.tunnel) {
        await killPid(sessionData.tunnel.pid);
      }
      if (sessionData && sessionData.server) {
        await killPid(sessionData.server.pid);
      }
      // remove session folder
      if (sessionData && sessionData.sessionDir && SESSION_DIR_RE.test(sessionData.sessionDir)) {
        fs.rmSync(sessionData.sessionDir, { recursive: true, force: true });
      }
      // remove session data from memory store
      if (DEBUG) console.log("Destroying session in memory store");
      await sessionStoreDestroy(this.sessionID);
      // cancel and remove shceduled cleanup object because it is complete
      if (scheduledCleanups[this.sessionID]) {
        scheduledCleanups[this.sessionID].cancel();
        delete scheduledCleanups[this.sessionID];
      }
    } else {
      if (DEBUG) console.log("Session ID: " + this.sessionID + " does not exist");
    }
  } catch (error) {
    console.log(error);
  }
}

// ---------------------------------------------------------------------------
// Entry point + test exports
// ---------------------------------------------------------------------------
if (require.main === module) {
  startProxy(PORT, true);
  var startIdx = START_PROXY_PORT;
  while (startIdx <= END_PROXY_PORT) { startProxy(startIdx++, false); };

  // handle possible memory leak per https://github.com/nodejs/node/issues/42154
  process.on('uncaughtException', (error, origin) => {
    if (error?.code === 'ECONNRESET') return;
    console.error('UNCAUGHT EXCEPTION');
    console.error(error);
    console.error(origin);
    process.exit(1);
  });
}

module.exports = {
  validateSessionRequest,
  validPort,
  UUID_RE,
  IDENT_RE,
  SESSION_DIR_RE,
  PATH_TOKEN_REGEX,
  stripPathTokenPrefix,
  rateLimitCheck,
  rateLimitKey,
  HttpError,
  startSession,
  sessionStore,
  sessionStoreAll,
  sessionStoreGet,
  cleanupSession,
  COOKIE_PREFIX,
};

