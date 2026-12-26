// angel_inlace admin server
// - Server-verified passkey (biometric / device PIN) login via WebAuthn
// - Server-verified Google Authenticator (TOTP) login
// - Item writes go to your Google Sheet (via Apps Script) or to server/data/items.json
// Run:  npm install && npm start      (inside the server folder)

import express from "express";
import QRCode from "qrcode";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse
} from "@simplewebauthn/server";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const DATA = path.join(__dirname, "data");
const UPLOADS = path.join(DATA, "uploads");
fs.mkdirSync(UPLOADS, { recursive: true });

/* ---------- env ---------- */
(function loadEnv(file) {
  let text = "";
  try { text = fs.readFileSync(file, "utf8"); } catch { return; }
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/.exec(line);
    if (!m || line.trim().startsWith("#")) continue;
    let v = m[2].trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
    process.env[m[1]] = v;
  }
})(path.join(__dirname, ".env"));

const PORT = Number(process.env.PORT) || 8080;
const HOST = process.env.HOST || (process.env.PORT ? "0.0.0.0" : "127.0.0.1");
const SITE_ORIGIN = String(process.env.SITE_ORIGIN || "").replace(/\/+$/, "");
const SHEET_ID = String(process.env.GOOGLE_SHEET_ID || "").trim();
const SHEET_WEBAPP = String(process.env.GOOGLE_SHEETS_WEBAPP_URL || "").trim();
const SHEET_SECRET = String(process.env.GOOGLE_SHEETS_SECRET || "").trim();
const SESSION_MS = Math.max(15, Number(process.env.SESSION_MINUTES) || 480) * 60 * 1000;
const COOKIE_NAME = "ai_sid";

/* ---------- small helpers ---------- */
class ApiError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code || ""; }
}
function readJson(file, fallback) { try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch { return fallback; } }
function writeJson(file, val) {
  const tmp = file + "." + process.pid + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(val, null, 2));
  fs.renameSync(tmp, file);
}
function clean(v, max) {
  if (v === null || v === undefined) return "";
  return String(v).replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, max);
}
function safeEqual(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  if (x.length !== y.length) return false;
  return crypto.timingSafeEqual(x, y);
}
function safeImage(u) {
  if (typeof u !== "string") return "";
  const s = u.trim();
  if (!s || s.length > 700) return "";
  if (/^assets\/[A-Za-z0-9._/-]+$/.test(s) && !s.includes("..")) return s;
  if (/^\/uploads\/[A-Za-z0-9._-]+$/.test(s)) return s;
  if (/^[a-z][a-z0-9+.-]*:/i.test(s) && !/^https?:\/\//i.test(s)) return "";
  const drive = /(?:drive|docs)\.google\.com\/[^\s"'<>]*?(?:(?:\/d\/)|(?:[?&]id=))([\w-]{10,})/i.exec(s);
  if (drive) return "https://drive.google.com/thumbnail?id=" + encodeURIComponent(drive[1]) + "&sz=w1000";
  try {
    const raw = /^https?:\/\//i.test(s) ? s.replace(/^http:/i, "https://") : "https://" + s.replace(/^\/+/, "");
    const url = new URL(raw);
    if (url.protocol !== "https:" || url.username || url.password) return "";
    if (!url.hostname.includes(".") || url.hostname.length > 253) return "";
    return url.href.slice(0, 600);
  } catch { return ""; }
}
function normalizeItem(raw) {
  if (!raw || typeof raw !== "object") return null;
  const name = clean(raw.name, 80);
  if (!name) return null;
  const price = clean(raw.price == null ? "" : String(raw.price), 12).replace(/^₱\s*/, "");
  const rawOwn = raw.ownPrice !== undefined ? raw.ownPrice : (raw.ownprice !== undefined ? raw.ownprice : raw.own_price);
  const ownPrice = rawOwn === true || rawOwn === 1 || String(rawOwn).trim().toLowerCase() === "true" || String(rawOwn).trim() === "1" || String(rawOwn).trim().toLowerCase() === "yes";
  return {
    name,
    category: clean(raw.category, 30),
    size: clean(raw.size, 40),
    details: clean(raw.details, 240),
    price: /^\d{0,7}(\.\d{1,2})?$/.test(price) ? price : "",
    status: clean(raw.status, 12).toLowerCase() === "sold" ? "sold" : "available",
    ownPrice,
    arrival: clean(raw.arrival !== undefined ? raw.arrival : raw.arrives, 40),
    photo: safeImage(raw.photo),
    back: safeImage(raw.back)
  };
}
function publicFields(it) {
  return { name: it.name, category: it.category, size: it.size, details: it.details, price: it.price, status: it.status, ownPrice: !!it.ownPrice, arrival: it.arrival, photo: it.photo, back: it.back };
}

/* ---------- auth store ---------- */
const AUTH_FILE = path.join(DATA, "auth.json");
const SETUP_FILE = path.join(DATA, "setup-token.txt");
function getAuth() {
  const a = readJson(AUTH_FILE, {});
  return {
    passkeys: Array.isArray(a.passkeys) ? a.passkeys.filter(p => p && typeof p.id === "string" && typeof p.publicKey === "string") : [],
    totp: a.totp && typeof a.totp.secret === "string" ? a.totp : null
  };
}
function envTotpSecret() { return String(process.env.TOTP_SECRET || "").trim(); }
function totpSecret() { const e = envTotpSecret(); return e || (getAuth().totp && getAuth().totp.secret) || ""; }
function authConfigured() { return !!envTotpSecret() || getAuth().passkeys.length > 0 || !!getAuth().totp; }
function setAuth(a) { writeJson(AUTH_FILE, { passkeys: a.passkeys, totp: a.totp }); }
function loadSetupToken() {
  const env = String(process.env.ADMIN_SETUP_TOKEN || "").trim();
  if (env.length >= 8) return env;
  let t = "";
  try { t = fs.readFileSync(SETUP_FILE, "utf8").trim(); } catch {}
  if (!/^[A-Za-z0-9_-]{16,}$/.test(t)) {
    t = crypto.randomBytes(18).toString("base64url");
    try { fs.writeFileSync(SETUP_FILE, t, { mode: 0o600 }); } catch {}
  }
  return t;
}
const SETUP_TOKEN = loadSetupToken();

/* ---------- rate limit ---------- */
const rate = new Map(); // key -> { fails, until, start }
function rateBlocked(key) {
  const r = rate.get(key);
  if (!r) return 0;
  const now = Date.now();
  if (r.until > now) return Math.ceil((r.until - now) / 1000);
  const win = r.windowMs || 600000;
  if (now - r.start > win) { rate.delete(key); return 0; }
  return 0;
}
function rateFail(key, maxFails, lockMs, windowMs) {
  const now = Date.now();
  let r = rate.get(key);
  if (!r || now - r.start > windowMs) r = { fails: 0, until: 0, start: now, windowMs: windowMs };
  r.fails++;
  if (r.fails >= maxFails) { r.until = now + lockMs; r.fails = 0; r.start = now; r.windowMs = windowMs; }
  r.windowMs = windowMs;
  rate.set(key, r);
}
function rateClear(key) { rate.delete(key); }
setInterval(() => { const now = Date.now(); for (const [k, r] of rate) if (r.until < now && now - r.start > 600000) rate.delete(k); }, 60000).unref();

/* ---------- TOTP (server side) ---------- */
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function b32enc(buf) {
  let bits = 0, val = 0, out = "";
  for (const b of buf) {
    val = (val << 8) | b; bits += 8;
    while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}
function b32dec(s) {
  s = String(s).toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0, val = 0;
  const out = [];
  for (const c of s) {
    val = (val << 5) | B32.indexOf(c); bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
function totpCode(secret, step) {
  const msg = Buffer.alloc(8);
  msg.writeUInt32BE(Math.floor(step / 4294967296), 0);
  msg.writeUInt32BE(step >>> 0, 4);
  const mac = crypto.createHmac("sha1", b32dec(secret)).update(msg).digest();
  const off = mac[mac.length - 1] & 0x0f;
  const num = (((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3]) % 1000000;
  return String(num).padStart(6, "0");
}
function checkTotp(secret, code, lastStep) {
  if (!/^\d{6}$/.test(String(code || ""))) return 0;
  const now = Math.floor(Date.now() / 30000);
  for (let d = -1; d <= 1; d++) {
    const step = now + d;
    if (lastStep && step <= lastStep) continue;
    if (safeEqual(totpCode(secret, step), code)) return step;
  }
  return 0;
}

/* ---------- sessions + cookies ---------- */
const sessions = new Map(); // token -> { exp, created }
const setupTickets = new Map(); // ticket -> exp
const challenges = new Map(); // id -> { challenge|secret, origin, rpID, exp, kind }
const passkeyInvites = new Map(); // ticket -> exp
function parseCookies(req) {
  const out = {};
  const raw = String(req.headers.cookie || "");
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
function getOrigin(req) {
  if (SITE_ORIGIN) return SITE_ORIGIN;
  const proto = String(req.headers["x-forwarded-proto"] || req.protocol || "http").split(",")[0].trim();
  const host = String(req.headers["x-forwarded-host"] || req.headers.host || "").split(",")[0].trim();
  return proto + "://" + host;
}
function getRpID(req) {
  if (process.env.RP_ID) return String(process.env.RP_ID).trim();
  return new URL(getOrigin(req)).hostname;
}
function isSecureReq(req) {
  return getOrigin(req).startsWith("https:") || process.env.COOKIE_SECURE === "1";
}
function sessionFromReq(req) {
  const token = parseCookies(req)[COOKIE_NAME];
  if (!token) return null;
  const s = sessions.get(token);
  if (!s) return null;
  if (s.exp < Date.now()) { sessions.delete(token); return null; }
  s.exp = Date.now() + SESSION_MS;
  return s;
}
function startSession(req, res) {
  const token = crypto.randomBytes(32).toString("base64url");
  sessions.set(token, { exp: Date.now() + SESSION_MS, created: Date.now() });
  res.setHeader("Set-Cookie", `${COOKIE_NAME}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.floor(SESSION_MS / 1000)}${isSecureReq(req) ? "; Secure" : ""}`);
}
function endSession(req, res) {
  const token = parseCookies(req)[COOKIE_NAME];
  if (token) sessions.delete(token);
  res.setHeader("Set-Cookie", `${COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${isSecureReq(req) ? "; Secure" : ""}`);
}
function requireAdmin(req, res, next) {
  if (!sessionFromReq(req)) return res.status(401).json({ error: "Please sign in first.", code: "unauthorized" });
  next();
}
function authorizeSetup(req, res, next) {
  if (sessionFromReq(req)) return next();
  const auth = getAuth();
  if (auth.passkeys.length || auth.totp) return res.status(403).json({ error: "Setup is already done. Sign in instead." });
  const ticket = String(req.headers["x-setup-ticket"] || "");
  const exp = setupTickets.get(ticket);
  if (!exp || exp < Date.now()) return res.status(401).json({ error: "Setup session expired. Enter the setup token again." });
  next();
}
function authorizePasskeyReg(req, res, next) {
  if (sessionFromReq(req)) return next();
  const invite = String(req.headers["x-passkey-invite"] || "").trim();
  const iexp = passkeyInvites.get(invite);
  if (invite && iexp && iexp > Date.now()) return next();
  return authorizeSetup(req, res, next);
}
function newChallenge(data) {
  const id = crypto.randomBytes(12).toString("base64url");
  challenges.set(id, Object.assign({ exp: Date.now() + 5 * 60 * 1000 }, data));
  return id;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of challenges) if (v.exp < now) challenges.delete(k);
  for (const [k, v] of setupTickets) if (v < now) setupTickets.delete(k);
  for (const [k, v] of sessions) if (v.exp < now) sessions.delete(k);
}, 60000).unref();

/* ---------- item store: Google Sheet or local JSON ---------- */
const ITEMS_FILE = path.join(DATA, "items.json");
const SEED_FILE = path.join(__dirname, "seed.json");
const sheetMode = !!SHEET_ID;
let itemsCache = { at: 0, items: null };
const CACHE_MS = 6000;

function csvParse(t) {
  const R = [[""]];
  let q = false;
  for (let i = 0; i < t.length; i++) {
    const c = t[i], r = R[R.length - 1];
    if (q) {
      if (c === '"') { if (t[i + 1] === '"') { r[r.length - 1] += '"'; i++; } else q = false; }
      else r[r.length - 1] += c;
    } else if (c === '"') q = true;
    else if (c === ",") r.push("");
    else if (c === "\n") R.push([""]);
    else if (c !== "\r") r[r.length - 1] += c;
  }
  return R;
}
async function sheetRead() {
  const url = `https://docs.google.com/spreadsheets/d/${encodeURIComponent(SHEET_ID)}/gviz/tq?tqx=out:csv&headers=1&t=${Date.now()}`;
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 12000);
  try {
    const res = await fetch(url, { signal: ctl.signal, cache: "no-store" });
    if (!res.ok) throw new ApiError(502, "Could not read the Google Sheet (HTTP " + res.status + "). Make sure link sharing is on: Anyone with the link can view.");
    const text = await res.text();
    const rows = csvParse(text);
    if (!rows.length || rows.length === 1 && !rows[0].join("").trim()) return [];
    const head = rows[0].map(s => s.trim().toLowerCase());
    const hasId = head.includes("id");
    const out = [];
    for (let i = 1; i < rows.length && out.length < 600; i++) {
      const row = rows[i], o = {};
      head.forEach((k, j) => { if (k) o[k] = row[j] || ""; });
      const it = normalizeItem(o);
      if (!it) continue;
      const sheetRow = i + 1;
      const rawId = clean(o.id, 60);
      const id = hasId && rawId ? rawId : "row-" + sheetRow;
      out.push(Object.assign({ id }, it, { _row: hasId ? null : sheetRow }));
    }
    return out;
  } finally { clearTimeout(timer); }
}
async function sheetWrite(payload) {
  if (!SHEET_WEBAPP || !SHEET_SECRET) {
    throw new ApiError(503, "Google Sheet writing is not set up. Add GOOGLE_SHEETS_WEBAPP_URL and GOOGLE_SHEETS_SECRET to server/.env, then restart.");
  }
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 20000);
  try {
    const res = await fetch(SHEET_WEBAPP, {
      method: "POST",
      headers: { "Content-Type": "text/plain;charset=utf-8" },
      body: JSON.stringify(Object.assign({ secret: SHEET_SECRET }, payload)),
      redirect: "follow",
      signal: ctl.signal
    });
    const text = await res.text();
    let data = null;
    try { data = JSON.parse(text); } catch {}
    if (!res.ok || !data || data.ok !== true) {
      throw new ApiError(502, "Google Sheet write failed" + (data && data.error ? ": " + data.error : "."));
    }
    return data;
  } catch (e) {
    if (e instanceof ApiError) throw e;
    throw new ApiError(502, "Google Sheet write failed. Check the Apps Script URL, the shared secret, and that the script is deployed for anyone.");
  } finally { clearTimeout(timer); }
}
function seedItems() {
  const seed = readJson(SEED_FILE, []);
  const now = Date.now();
  const out = [];
  for (let i = 0; i < seed.length; i++) {
    const it = normalizeItem(seed[i]);
    if (!it) continue;
    out.push(Object.assign({ id: "seed-" + String(i + 1).padStart(2, "0") }, it, { createdAt: now - i, updatedAt: now }));
  }
  return out;
}
function localItems() {
  let arr = readJson(ITEMS_FILE, null);
  if (!Array.isArray(arr)) { arr = seedItems(); writeJson(ITEMS_FILE, arr); }
  return arr.filter(x => x && typeof x.id === "string").map(x => Object.assign({}, x, normalizeItem(x) || x));
}
async function listItems(force) {
  if (sheetMode) {
    if (!force && itemsCache.items && Date.now() - itemsCache.at < CACHE_MS) return itemsCache.items;
    const arr = await sheetRead();
    itemsCache = { at: Date.now(), items: arr };
    return arr;
  }
  return localItems();
}
function stripRow(it) {
  const c = Object.assign({}, it);
  delete c._row;
  return c;
}
async function itemCreate(data) {
  const base = normalizeItem(data);
  if (!base) throw new ApiError(400, "Name is required.");
  const now = Date.now();
  const item = Object.assign({ id: "it_" + crypto.randomBytes(8).toString("hex") }, base, { createdAt: now, updatedAt: now });
  if (sheetMode) {
    await sheetWrite({ action: "upsert", item: Object.assign({ id: item.id, createdAt: now }, publicFields(item)) });
    itemsCache.at = 0;
  } else {
    const arr = localItems();
    arr.unshift(item);
    writeJson(ITEMS_FILE, arr);
  }
  return item;
}
async function itemUpdate(id, data) {
  const cur = (await listItems(true)).find(x => x.id === id);
  if (!cur) throw new ApiError(404, "Item not found. Refresh and try again.");
  const next = Object.assign({}, cur, normalizeItem(Object.assign({}, cur, data)), { id: cur.id, updatedAt: Date.now() });
  if (sheetMode) {
    await sheetWrite({ action: "upsert", row: cur._row || undefined, item: Object.assign({ id: next.id, createdAt: cur.createdAt || Date.now() }, publicFields(next)) });
    itemsCache.at = 0;
  } else {
    const arr = localItems();
    const i = arr.findIndex(x => x.id === id);
    if (i < 0) throw new ApiError(404, "Item not found.");
    arr[i] = next;
    writeJson(ITEMS_FILE, arr);
  }
  return next;
}
async function itemDelete(id) {
  const cur = (await listItems(true)).find(x => x.id === id);
  if (!cur) throw new ApiError(404, "Item not found. Refresh and try again.");
  if (sheetMode) {
    await sheetWrite({ action: "delete", id: cur.id, row: cur._row || undefined });
    itemsCache.at = 0;
  } else {
    writeJson(ITEMS_FILE, localItems().filter(x => x.id !== id));
  }
}
async function importSeed() {
  const existing = await listItems(true);
  if (existing.length) throw new ApiError(409, "The catalog is not empty. Delete items or use a blank sheet first.");
  const seed = seedItems();
  if (sheetMode) {
    for (const it of seed) {
      await sheetWrite({ action: "upsert", item: Object.assign({ id: it.id, createdAt: it.createdAt }, publicFields(it)) });
    }
    itemsCache.at = 0;
  } else {
    writeJson(ITEMS_FILE, seed);
  }
  return seed.length;
}

/* ---------- express app ---------- */
const app = express();
app.disable("x-powered-by");
if (process.env.TRUST_PROXY === "1") app.set("trust proxy", 1);
app.use(express.json({ limit: "5mb" }));

const CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: blob: https:; connect-src 'self' https://docs.google.com https://chrizylle-website.onrender.com; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (!req.path.startsWith("/api/")) res.setHeader("Content-Security-Policy", CSP);
  next();
});
// CSRF guard for state-changing API calls
app.use("/api", (req, res, next) => {
  if (req.method === "GET" || req.method === "HEAD") return next();
  if (req.get("x-requested-with") !== "ai-admin") return res.status(403).json({ error: "Bad request.", code: "csrf" });
  next();
});
function wrap(fn) {
  return (req, res) => {
    Promise.resolve(fn(req, res)).catch(e => {
      if (e instanceof ApiError) return res.status(e.status).json({ error: e.message, code: e.code || undefined });
      console.error("[error]", req.method, req.path, e);
      res.status(500).json({ error: "Server error. Check the server terminal." });
    });
  };
}
function clientKey(req, prefix) { return prefix + ":" + (req.ip || req.socket.remoteAddress || "unknown"); }

/* --- status --- */
app.get("/api/status", wrap(async (req, res) => {
  const auth = getAuth();
  const envT = !!envTotpSecret();
  res.json({
    ok: true,
    setup: envT || auth.passkeys.length > 0 || !!auth.totp,
    passkey: auth.passkeys.length > 0,
    totp: envT || !!auth.totp,
    authenticated: !!sessionFromReq(req),
    source: sheetMode ? "sheet" : "local",
    sheetWrite: !sheetMode || !!(SHEET_WEBAPP && SHEET_SECRET),
    sessionMinutes: Math.round(SESSION_MS / 60000)
  });
}));

/* --- public items --- */
app.get("/api/items", wrap(async (req, res) => {
  const items = await listItems(false);
  res.setHeader("Cache-Control", "no-store");
  res.json({ items: items.map(stripRow), source: sheetMode ? "sheet" : "local" });
}));

/* --- first-time setup --- */
app.post("/api/setup/token", wrap(async (req, res) => {
  const auth = getAuth();
  if (envTotpSecret() || auth.passkeys.length || auth.totp) throw new ApiError(409, "Setup is already done. Sign in instead.");
  const key = clientKey(req, "setup");
  const wait = rateBlocked(key);
  if (wait) throw new ApiError(429, `Too many tries. Wait ${wait} seconds.`);
  const given = String((req.body && req.body.token) || "").trim();
  if (!safeEqual(given, SETUP_TOKEN)) { rateFail(key, 6, 60000, 600000); throw new ApiError(401, "That setup token is not correct. Check the server terminal window."); }
  rateClear(key);
  const ticket = crypto.randomBytes(24).toString("base64url");
  setupTickets.set(ticket, Date.now() + 10 * 60 * 1000);
  res.json({ ok: true, ticket });
}));

/* --- setup: passkey --- */
app.post("/api/setup/passkey/options", authorizePasskeyReg, wrap(async (req, res) => {
  const origin = getOrigin(req), rpID = getRpID(req);
  const auth = getAuth();
  const options = await generateRegistrationOptions({
    rpName: "angel_inlace admin",
    rpID,
    userName: "angel_inlace-admin",
    userDisplayName: "angel_inlace admin",
    userID: crypto.randomBytes(16),
    timeout: 60000,
    attestationType: "none",
    excludeCredentials: auth.passkeys.map(p => ({ id: p.id, transports: p.transports || [] })),
    authenticatorSelection: { residentKey: "preferred", userVerification: "required", authenticatorAttachment: "platform" },
    supportedAlgorithmIDs: [-7, -257]
  });
  const id = newChallenge({ challenge: options.challenge, origin, rpID, kind: "reg" });
  res.json({ id, options });
}));
app.post("/api/setup/passkey/verify", authorizePasskeyReg, wrap(async (req, res) => {
  const id = String((req.body && req.body.id) || "");
  const ch = challenges.get(id);
  challenges.delete(id);
  if (!ch || ch.kind !== "reg" || ch.exp < Date.now()) throw new ApiError(400, "Passkey request expired. Try again.");
  let verification;
  try {
    verification = await verifyRegistrationResponse({
      response: req.body && req.body.response,
      expectedChallenge: ch.challenge,
      expectedOrigin: ch.origin,
      expectedRPID: ch.rpID,
      requireUserVerification: true,
      supportedAlgorithmIDs: [-7, -257]
    });
  } catch (e) { console.error("[passkey verify]", e && e.message); throw new ApiError(400, "Passkey could not be verified. Open the site from the same address and try again."); }
  if (!verification.verified || !verification.registrationInfo) throw new ApiError(400, "Passkey could not be verified.");
  const cred = verification.registrationInfo.credential;
  const auth = getAuth();
  auth.passkeys = auth.passkeys.filter(p => p.id !== cred.id);
  auth.passkeys.push({ id: cred.id, publicKey: Buffer.from(cred.publicKey).toString("base64url"), counter: cred.counter || 0, transports: cred.transports || [], createdAt: Date.now() });
  setAuth(auth);
  const usedInvite = String(req.headers["x-passkey-invite"] || "").trim();
  if (usedInvite && passkeyInvites.has(usedInvite)) passkeyInvites.delete(usedInvite);
  startSession(req, res);
  res.json({ ok: true, authenticated: true });
}));

/* --- setup: Google Authenticator --- */
app.post("/api/setup/totp/begin", authorizeSetup, wrap(async (req, res) => {
  if (envTotpSecret()) throw new ApiError(409, "TOTP is configured via TOTP_SECRET env var.");
  const secret = b32enc(crypto.randomBytes(20));
  const id = newChallenge({ secret, kind: "totpreg" });
  const uri = `otpauth://totp/${encodeURIComponent("angel_inlace:admin")}?secret=${secret}&issuer=angel_inlace&algorithm=SHA1&digits=6&period=30`;
  let qr = "";
  try { qr = await QRCode.toDataURL(uri, { margin: 1, width: 180 }); } catch (e) { qr = ""; }
  res.json({ id, secret, uri, qr });
}));
app.post("/api/setup/totp/verify", authorizeSetup, wrap(async (req, res) => {
  const id = String((req.body && req.body.id) || "");
  const ch = challenges.get(id);
  if (!ch || ch.kind !== "totpreg" || ch.exp < Date.now()) { challenges.delete(id); throw new ApiError(400, "Setup expired. Start again."); }
  const step = checkTotp(ch.secret, req.body && req.body.code, 0);
  if (!step) throw new ApiError(400, "That code did not match. Check the time on your phone and try again.");
  challenges.delete(id);
  const auth = getAuth();
  auth.totp = { secret: ch.secret, lastStep: step, createdAt: Date.now() };
  setAuth(auth);
  startSession(req, res);
  res.json({ ok: true, authenticated: true });
}));

/* --- login --- */
app.post("/api/auth/passkey/options", wrap(async (req, res) => {
  const key = clientKey(req, "plogin");
  const wait = rateBlocked(key);
  if (wait) throw new ApiError(429, `Too many tries. Wait ${wait} seconds.`);
  const auth = getAuth();
  if (!auth.passkeys.length) throw new ApiError(400, "No passkey is registered.");
  const origin = getOrigin(req), rpID = getRpID(req);
  const options = await generateAuthenticationOptions({
    rpID,
    timeout: 60000,
    userVerification: "required",
    allowCredentials: auth.passkeys.map(p => ({ id: p.id, transports: p.transports || [] }))
  });
  const id = newChallenge({ challenge: options.challenge, origin, rpID, kind: "auth" });
  res.json({ id, options });
}));
app.post("/api/auth/passkey/verify", wrap(async (req, res) => {
  const key = clientKey(req, "plogin");
  const wait = rateBlocked(key);
  if (wait) throw new ApiError(429, `Too many tries. Wait ${wait} seconds.`);
  const id = String((req.body && req.body.id) || "");
  const ch = challenges.get(id);
  challenges.delete(id);
  if (!ch || ch.kind !== "auth" || ch.exp < Date.now()) throw new ApiError(400, "Sign-in request expired. Try again.");
  const response = req.body && req.body.response;
  const auth = getAuth();
  const stored = auth.passkeys.find(p => p.id === (response && response.id)) || auth.passkeys.find(p => p.id === (response && response.rawId));
  if (!stored) { rateFail(key, 20, 30000, 300000); throw new ApiError(401, "This passkey is not registered."); }
  let verification;
  try {
    verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: ch.challenge,
      expectedOrigin: ch.origin,
      expectedRPID: ch.rpID,
      requireUserVerification: true,
      credential: { id: stored.id, publicKey: Buffer.from(stored.publicKey, "base64url"), counter: stored.counter || 0, transports: stored.transports || [] }
    });
  } catch (e) { console.error("[passkey login]", e && e.message); rateFail(key, 20, 30000, 300000); throw new ApiError(401, "Passkey check failed. Try again."); }
  if (!verification.verified) { rateFail(key, 20, 30000, 300000); throw new ApiError(401, "Passkey check failed. Try again."); }
  stored.counter = Math.max(stored.counter || 0, verification.authenticationInfo.newCounter || 0);
  stored.lastUsedAt = Date.now();
  setAuth(auth);
  rateClear(key);
  startSession(req, res);
  res.json({ ok: true, authenticated: true });
}));
app.post("/api/auth/totp", wrap(async (req, res) => {
  const key = clientKey(req, "tlogin");
  const wait = rateBlocked(key);
  if (wait) throw new ApiError(429, `Too many tries. Wait ${wait} seconds.`);
  const auth = getAuth();
  const secret = envTotpSecret() || (auth.totp && auth.totp.secret);
  if (!secret) throw new ApiError(400, "Google Authenticator is not set up.");
  const lastStep = envTotpSecret() ? 0 : (auth.totp && auth.totp.lastStep) || 0;
  const step = checkTotp(secret, req.body && req.body.code, lastStep);
  if (!step) { rateFail(key, 5, 30000, 300000); throw new ApiError(401, "That code is not correct, or it was already used. Wait for a fresh code."); }
  if (!envTotpSecret() && auth.totp) { auth.totp.lastStep = step; setAuth(auth); }
  rateClear(key);
  startSession(req, res);
  res.json({ ok: true, authenticated: true });
}));
app.post("/api/auth/logout", wrap(async (req, res) => { endSession(req, res); res.json({ ok: true }); }));
app.get("/api/auth/me", wrap(async (req, res) => { res.json({ authenticated: !!sessionFromReq(req) }); }));

/* --- admin: items --- */
app.get("/api/admin/items", requireAdmin, wrap(async (req, res) => {
  const items = await listItems(true);
  res.json({ items: items.map(stripRow), source: sheetMode ? "sheet" : "local" });
}));
app.post("/api/admin/items", requireAdmin, wrap(async (req, res) => {
  const item = await itemCreate(req.body || {});
  res.status(201).json({ item });
}));
app.put("/api/admin/items/:id", requireAdmin, wrap(async (req, res) => {
  const item = await itemUpdate(String(req.params.id), req.body || {});
  res.json({ item });
}));
app.delete("/api/admin/items/:id", requireAdmin, wrap(async (req, res) => {
  await itemDelete(String(req.params.id));
  res.json({ ok: true });
}));
app.post("/api/admin/passkey/invite", requireAdmin, wrap(async (req, res) => {
  const ticket = crypto.randomBytes(24).toString("base64url");
  passkeyInvites.set(ticket, Date.now() + 10 * 60 * 1000);
  res.json({ ok: true, ticket });
}));
app.post("/api/admin/import-seed", requireAdmin, wrap(async (req, res) => {
  const count = await importSeed();
  res.json({ ok: true, count });
}));
app.post("/api/admin/photo", requireAdmin, wrap(async (req, res) => {
  const dataUrl = typeof (req.body && req.body.dataUrl) === "string" ? req.body.dataUrl : "";
  const m = /^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/.exec(dataUrl);
  if (!m) throw new ApiError(400, "Photo must be a JPEG, PNG or WEBP.");
  const buf = Buffer.from(m[2], "base64");
  if (!buf.length) throw new ApiError(400, "Photo is empty.");
  if (buf.length > 3 * 1024 * 1024) throw new ApiError(400, "Photo is too large (max 3 MB).");
  const file = crypto.randomBytes(10).toString("hex") + "." + (m[1] === "jpeg" ? "jpg" : m[1]);
  // Render's disk is wiped on each deploy. Keep uploads in the owner's Google Drive
  // through the Sheet script so photos stay on the shop.
  if (sheetMode && SHEET_WEBAPP && SHEET_SECRET) {
    try {
      const r = await sheetWrite({ action: "upload", dataUrl, name: file });
      const url = safeImage(r && r.url);
      if (url) return res.json({ ok: true, url });
    } catch (e) { console.error("[photo upload]", e && e.message); }
  }
  fs.writeFileSync(path.join(UPLOADS, file), buf);
  res.json({ ok: true, url: "/uploads/" + file });
}));

/* --- static site (allowlist only, server files are never served) --- */
const INDEX = path.join(ROOT, "index.html");
const ASSETS = path.join(ROOT, "assets");
app.get(["/", "/index.html"], (req, res) => {
  res.setHeader("Cache-Control", "no-cache");
  res.sendFile(INDEX);
});
app.use("/assets", express.static(ASSETS, { fallthrough: false, maxAge: "7d" }));
app.use("/uploads", express.static(UPLOADS, { fallthrough: false, maxAge: "30d" }));
app.use("/api", (req, res) => res.status(404).json({ error: "Not found." }));
app.use((req, res) => res.status(404).type("text/plain").send("Not found"));

app.use((err, req, res, next) => {
  const code = Number(err && (err.status || err.statusCode)) || 500;
  if (code === 413 || (err && err.type === "entity.too.large")) return res.status(413).json({ error: "Photo is too big." });
  // A missing file or a bad request is not a server fault: answer with its own code.
  if (code < 500) return res.status(code).type("text/plain").send(code === 404 ? "Not found" : "Bad request");
  console.error("[server error]", err);
  res.status(500).json({ error: "Server error." });
});

app.listen(PORT, HOST, () => {
  const auth = getAuth();
  if (HOST === "127.0.0.1" || HOST === "0.0.0.0") console.log("  Tip:   open http://localhost:" + PORT + " (not 127.0.0.1) so passkey login works.");
  const url = `http://localhost:${PORT}`;
  console.log("");
  console.log("angel_inlace server is running");
  console.log("  Open:  " + (SITE_ORIGIN || url));
  console.log("  Items: " + (sheetMode ? ("Google Sheet " + SHEET_ID.slice(0, 8) + "… " + (SHEET_WEBAPP && SHEET_SECRET ? "(read + write)" : "(read only: Sheet write is not configured)")) : "local file server/data/items.json"));
  if (SHEET_ID && !(SHEET_WEBAPP && SHEET_SECRET)) console.log("  Note:  set GOOGLE_SHEETS_WEBAPP_URL and GOOGLE_SHEETS_SECRET in server/.env to save items into the Sheet.");
  if (!auth.passkeys.length && !auth.totp) {
    console.log("");
    console.log("  FIRST-TIME SETUP TOKEN (keep private):");
    console.log("  " + SETUP_TOKEN);
    console.log("  Open the site, click Admin, and paste this token.");
  } else {
    console.log("  Admin login: " + [auth.passkeys.length ? "passkey" : "", auth.totp ? "authenticator" : ""].filter(Boolean).join(" + "));
  }
  console.log("");
});
