const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const ROOT = __dirname;

// Load .env file if present (no external dependencies required)
function loadEnvFile() {
  const envPath = path.join(ROOT, '.env');
  if (!fs.existsSync(envPath)) return;
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const val = trimmed.slice(eqIdx + 1).trim().replace(/^['"]|['"]$/g, '');
    if (key && !process.env[key]) {
      process.env[key] = val;
    }
  }
}
loadEnvFile();

// Database folder and certificate folder: inside the app by default; on a cloud host point
// them at persistent storage (e.g. DATA_DIR=/home/data, CERT_DIR=/home/data/lmtc).
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(ROOT, 'data'));
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

function envInt(name, def) {
  const v = parseInt(process.env[name], 10);
  return Number.isFinite(v) && v > 0 ? v : def;
}
function envFlag(name, def) {
  const v = String(process.env[name] || '').trim().toLowerCase();
  if (!v) return def;
  return ['1', 'true', 'yes', 'on'].includes(v);
}

// ── SETTINGS (all optional, see .env.example) ───────────────────────
const PORT = envInt('PORT', 8999);
const SESSION_HOURS = envInt('SESSION_HOURS', 12);          // login lifetime
const JSON_LIMIT_BYTES = 1024 * 1024;                       // normal API bodies: 1 MB
const TRUST_PROXY = envFlag('TRUST_PROXY', false);          // set when behind a reverse proxy / load balancer
const FORCE_HTTPS = envFlag('FORCE_HTTPS', false);          // redirect http -> https (needs TRUST_PROXY)
const CSP_MODE = String(process.env.CSP_MODE || 'enforce').trim().toLowerCase(); // enforce | report | off
// WAL is fastest on a local disk; use DELETE when the database sits on a network share
const SQLITE_JOURNAL_MODE = ['WAL', 'DELETE', 'TRUNCATE'].includes(String(process.env.SQLITE_JOURNAL_MODE || '').toUpperCase())
  ? String(process.env.SQLITE_JOURNAL_MODE).toUpperCase() : 'WAL';

const mimeTypes = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  // ES modules (PDF reader): browsers only run modules sent with a JavaScript type
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  // Packed OCR language data: sent as raw bytes, the OCR library unpacks it itself
  '.gz': 'application/octet-stream'
};

// ── SECURITY HEADERS ─────────────────────────────────────────────────
// The page uses inline scripts/handlers, so 'unsafe-inline' stays for now; every
// other source is limited to this server and the fixed CDN the page loads.
// PDF reading and OCR files are served from this server (vendor/), so drawings
// never leave the browser and no outside script host is needed for them.
const CDN_SCRIPTS = 'https://cdn.sheetjs.com';
const CSP = [
  "default-src 'self'",
  `script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' blob: ${CDN_SCRIPTS}`,
  "worker-src 'self' blob:",
  `connect-src 'self' blob: data: ${CDN_SCRIPTS} https://fonts.googleapis.com https://fonts.gstatic.com`,
  "img-src 'self' data: blob:",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' data: https://fonts.gstatic.com",
  "frame-src 'self' blob:",
  "object-src 'self' blob:",
  "media-src 'self' blob:",
  "manifest-src 'self'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'self'"
].join('; ');

function isHttpsRequest(req) {
  if (req.socket && req.socket.encrypted) return true;
  return TRUST_PROXY && String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https';
}

function setSecurityHeaders(req, res) {
  // Tells the page it is served by this server (login, shared history, certificates).
  // Without it (static hosting) the page runs in local mode.
  res.setHeader('X-KRYFS-App', 'server');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(self), microphone=(), geolocation=(), payment=(), usb=()');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  if (CSP_MODE === 'enforce') res.setHeader('Content-Security-Policy', CSP);
  else if (CSP_MODE === 'report') res.setHeader('Content-Security-Policy-Report-Only', CSP);
  if (isHttpsRequest(req)) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
}

// ── CLIENT IP ────────────────────────────────────────────────────────
function clientIp(req) {
  if (TRUST_PROXY) {
    let fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    // some proxies add the client port: "1.2.3.4:5678" or "[2001:db8::1]:5678"
    const v4 = fwd.match(/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/);
    const v6 = fwd.match(/^\[([0-9a-fA-F:.]+)\](?::\d+)?$/);
    if (v4) fwd = v4[1]; else if (v6) fwd = v6[1];
    if (fwd) return fwd.slice(0, 64);
  }
  return String((req.socket && req.socket.remoteAddress) || '').slice(0, 64);
}

// ── INPUT CLEANING ───────────────────────────────────────────────────
// Free text: drop control characters and the characters used to build HTML/script
// (< > " `), collapse whitespace, cap the length.
function cleanText(value, maxLen) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ')
    .replace(/[<>"`]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function cleanEmail(value) {
  const e = String(value || '').trim().toLowerCase();
  if (e.length > 120 || !/^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$/.test(e)) return '';
  return e;
}

// Number within [min, max]; null when empty; NaN when present but invalid
function cleanNumber(value, min, max) {
  if (value === null || value === undefined || value === '' || value === '—') return null;
  const n = typeof value === 'number' ? value : Number(String(value).trim());
  if (!Number.isFinite(n) || n < min || n > max) return NaN;
  return n;
}

const TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
function cleanTs(value) {
  const s = String(value || '');
  return TS_RE.test(s) && !isNaN(Date.parse(s)) ? s : '';
}

const ROLES = ['admin', 'full', 'limited'];
const AREA_UNITS = ['cm2', 'mm2'];

function passwordProblem(pw) {
  const s = String(pw || '');
  if (s.length < 8) return 'Password must be at least 8 characters';
  if (s.length > 128) return 'Password is too long';
  if (!/[A-Za-z]/.test(s) || !/[0-9]/.test(s)) return 'Password must contain letters and numbers';
  return null;
}

// ── GRADE CALCULATION (server is the source of truth) ────────────────
// Same tables and formula as the page; stored results never come from the browser.
const GRADES = [
  { grade: '23HP70D', min: 0.66, max: 0.70 },
  { grade: '23HP75D', min: 0.71, max: 0.75 },
  { grade: '23HP80D', min: 0.76, max: 0.80 },
  { grade: '23HP85D', min: 0.81, max: 0.85 },
  { grade: '23HP90D', min: 0.86, max: 0.90 },
  { grade: '23HP95D', min: 0.91, max: 0.95 },
  { grade: '27HP100', min: 0.96, max: 1.00 },
  { grade: '30HP105', min: 1.01, max: 1.05 },
  { grade: '27CG120', min: 1.06, max: 1.20 },
  { grade: '30CG130', min: 1.21, max: 99.0 }
];
const BF_POINTS = [
  { wt: 200, bf: 1.30 },
  { wt: 500, bf: 1.28 },
  { wt: 1000, bf: 1.25 },
  { wt: 2000, bf: 1.20 },
  { wt: 5000, bf: 1.15 },
  { wt: 15000, bf: 1.10 },
  { wt: 20000, bf: 1.08 }
];

// Customer actual average BF from measured NLL feedback; no data above 15,000 kg.
const BF_CUST_POINTS = [
  { wt: 200, bf: 1.27 },
  { wt: 500, bf: 1.2533 },
  { wt: 1000, bf: 1.2215 },
  { wt: 2000, bf: 1.1942 },
  { wt: 5000, bf: 1.1656 },
  { wt: 15000, bf: 1.1160 }
];

function interpBF(points, coreWt) {
  if (coreWt <= points[0].wt) return points[0].bf;
  if (coreWt >= points[points.length - 1].wt) return points[points.length - 1].bf;
  for (let i = 0; i < points.length - 1; i++) {
    const lo = points[i], hi = points[i + 1];
    if (coreWt >= lo.wt && coreWt <= hi.wt) {
      const t = (coreWt - lo.wt) / (hi.wt - lo.wt);
      return lo.bf + t * (hi.bf - lo.bf);
    }
  }
  return points[points.length - 1].bf;
}

// Same rule as the page: the highest of Standard and Customer actual BF.
// A 5-limb core raises the standard BF by ×1.10.
function getBF(coreWt, limbs) {
  const std = interpBF(BF_POINTS, coreWt) * (limbs === 5 ? 1.10 : 1);
  const cust = coreWt > BF_CUST_POINTS[BF_CUST_POINTS.length - 1].wt ? null : interpBF(BF_CUST_POINTS, coreWt);
  return cust !== null && cust > std ? cust : std;
}

function getGrade(wkg) {
  if (typeof wkg !== 'number' || isNaN(wkg)) return null;
  const rounded = parseFloat(wkg.toFixed(2));
  for (const g of GRADES) {
    if (rounded >= g.min && rounded <= g.max) return g;
  }
  return null;
}

function computeGrade(coreWt, nll, flux, freq, limbs) {
  const bf = getBF(coreWt, limbs);
  const wkgFD = nll / (coreWt * bf);
  const wkgFDConverted = freq === 60 ? wkgFD / 1.32 : wkgFD;
  let wkg17 = wkgFDConverted;
  if (flux !== null && !isNaN(flux) && flux >= 1.3 && flux <= 1.9) {
    if (flux < 1.5) wkg17 = (wkgFDConverted * Math.pow(1.7, 3)) / (Math.pow(flux, 2) * 1.5);
    else if (flux < 1.7) wkg17 = (wkgFDConverted * Math.pow(1.7, 3)) / Math.pow(flux, 3);
    else if (flux !== 1.7) wkg17 = (wkgFDConverted * Math.pow(1.7, 4)) / Math.pow(flux, 4);
  }
  const grade = getGrade(Math.round(wkg17 * 100) / 100);
  return {
    bf: parseFloat(bf.toFixed(4)),
    wkg: parseFloat(wkg17.toFixed(4)),
    grade: grade ? grade.grade : 'Out of Range'
  };
}

// Validates a calculation coming from the browser and recomputes its result.
function buildCalculation(b) {
  const coreWt = cleanNumber(b.coreWt, 0.001, 1e7);
  const nll = cleanNumber(b.nll, 0.001, 1e9);
  if (coreWt === null || nll === null || Number.isNaN(coreWt) || Number.isNaN(nll)) {
    return { error: 'Core weight and NLL must be positive numbers' };
  }
  // Optional values: anything unusable is stored as empty. The formula only uses
  // flux between 1.3 and 1.9 T and frequency 60 Hz, so this never changes a grade.
  const optional = (v, min, max) => { const n = cleanNumber(v, min, max); return Number.isNaN(n) ? null : n; };
  const flux = optional(b.flux, -1e6, 1e6);
  const freq = optional(b.freq, -1e6, 1e6);
  const rating = optional(b.rating, -1e9, 1e9);
  const vturn = optional(b.vturn, -1e9, 1e9);
  const area = optional(b.area, -1e12, 1e12);
  const limbs = Number(b.limbs) === 5 ? 5 : 3;
  const result = computeGrade(coreWt, nll, flux, freq, limbs);
  return {
    row: {
      refNo: cleanText(b.refNo, 80) || null,
      custName: cleanText(b.custName, 120) || null,
      grade: result.grade,
      wkg: result.wkg,
      bf: result.bf,
      coreWt, nll,
      freq,
      flux: flux === null ? null : String(flux),
      rating, vturn, area,
      areaUnit: area !== null && AREA_UNITS.includes(b.areaUnit) ? b.areaUnit : null,
      isFluxCalculated: b.isFluxCalculated ? 1 : 0,
      limbs,
      fileName: cleanText(b.fileName, 200) || null
    }
  };
}

// ── IN-MEMORY RATE LIMITS ────────────────────────────────────────────
const rateBuckets = new Map();
function hitLimit(key, limit, windowMs) {
  const now = Date.now();
  const list = (rateBuckets.get(key) || []).filter(t => now - t < windowMs);
  if (list.length >= limit) {
    rateBuckets.set(key, list);
    return Math.ceil((windowMs - (now - list[0])) / 1000);
  }
  list.push(now);
  rateBuckets.set(key, list);
  return 0;
}
function countHits(key, windowMs) {
  const now = Date.now();
  return (rateBuckets.get(key) || []).filter(t => now - t < windowMs).length;
}
function addHit(key) {
  const list = rateBuckets.get(key) || [];
  list.push(Date.now());
  rateBuckets.set(key, list);
}
setInterval(() => {
  const now = Date.now();
  for (const [key, list] of rateBuckets) {
    const keep = list.filter(t => now - t < 24 * 3600 * 1000);
    if (keep.length) rateBuckets.set(key, keep); else rateBuckets.delete(key);
  }
}, 10 * 60 * 1000).unref();

function tooMany(res, retryAfterSec, message) {
  res.setHeader('Retry-After', String(Math.max(1, retryAfterSec)));
  return sendJson(res, 429, { error: message || 'Too many requests. Please wait and try again.' });
}

// ── PUBLIC STATIC FILES (ALLOWLIST) ──────────────────────────────────
// Only these files may be downloaded by the browser. Add new frontend files here.
const PUBLIC_FILES = new Set([
  'index.html',
  'sw.js',
  'manifest.json',
  'logo.png',
  'icon-192.png',
  'icon-512.png',
  'extractor.js',
  'vendor/pdfjs/pdf.min.mjs',
  'vendor/pdfjs/pdf.worker.min.mjs',
  'vendor/tesseract/tesseract.min.js',
  'vendor/tesseract/worker.min.js',
  'vendor/tesseract/core/tesseract-core-lstm.wasm.js',
  'vendor/tesseract/core/tesseract-core-simd-lstm.wasm.js',
  'vendor/tesseract/core/tesseract-core-relaxedsimd-lstm.wasm.js',
  'vendor/tesseract/lang/eng.traineddata.gz'
]);

function isPublicFile(relPath) {
  if (!relPath || relPath.includes('\\') || relPath.includes('\0')) return false;
  return PUBLIC_FILES.has(relPath);
}

// ── VENDOR CERTIFICATES (LOGIN REQUIRED) ─────────────────────────────
// PDFs in ./lmtc are served only through GET /api/cert/<name>.pdf to logged-in users.
const CERT_DIR = path.resolve(process.env.CERT_DIR || path.join(ROOT, 'lmtc'));

function certPath(name) {
  // plain file name only: letters, digits, _ - . and space; must end in .pdf; no "..", no hidden files
  if (!/^[A-Za-z0-9_\-. ]+\.pdf$/i.test(name) || name.startsWith('.') || name.includes('..')) return null;
  return path.join(CERT_DIR, name);
}

// ── SQLITE DATABASE (USERS, LOGIN LOGS, CALCULATIONS, AUDIT) ─────────
const dbPath = path.join(DATA_DIR, 'kryfs.db');
const db = new DatabaseSync(dbPath);
db.exec(`PRAGMA journal_mode = ${SQLITE_JOURNAL_MODE};`);
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    business_unit TEXT NOT NULL DEFAULT '',
    department TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'full',
    is_active INTEGER NOT NULL DEFAULT 1,
    login_count INTEGER NOT NULL DEFAULT 0,
    last_login_at TEXT,
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS login_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    user_email TEXT NOT NULL,
    user_name TEXT NOT NULL,
    auth_method TEXT NOT NULL,
    device_info TEXT,
    ip_address TEXT,
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS calculations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    user_email TEXT NOT NULL,
    user_name TEXT NOT NULL,
    ref_no TEXT,
    cust_name TEXT,
    grade TEXT,
    wkg REAL,
    bf REAL,
    core_wt REAL,
    nll REAL,
    freq REAL,
    device_info TEXT,
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER,
    actor_email TEXT,
    action TEXT NOT NULL,
    target TEXT,
    details TEXT,
    ip_address TEXT,
    created_at TEXT NOT NULL
  );
`);

function getAuthSecret() {
  if (process.env.AUTH_SECRET) return process.env.AUTH_SECRET;
  const secretPath = path.join(DATA_DIR, '.auth_secret');
  if (fs.existsSync(secretPath)) return fs.readFileSync(secretPath, 'utf8').trim();
  const created = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(secretPath, created, 'utf8');
  return created;
}
const AUTH_SECRET = getAuthSecret();

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

// Used when the email is unknown, so a wrong email takes as long as a wrong password
const DUMMY_HASH = hashPassword(crypto.randomBytes(16).toString('hex'));

function verifyPassword(password, stored) {
  const parts = String(stored || '').split(':');
  if (parts.length !== 2) return false;
  const [salt, hash] = parts;
  const derived = crypto.scryptSync(String(password), salt, 64);
  const expected = Buffer.from(hash, 'hex');
  return expected.length === derived.length && crypto.timingSafeEqual(expected, derived);
}

// Token = base64url(payload).hmac. Payload carries the user's token_version (tv):
// changing a password, role or status bumps it and every older token stops working.
function signToken(user) {
  const payload = { id: user.id, tv: user.token_version || 0, exp: Date.now() + SESSION_HOURS * 3600 * 1000 };
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || token.length > 1024) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [data, sig] = parts;
  const expected = Buffer.from(crypto.createHmac('sha256', AUTH_SECRET).update(data).digest('base64url'));
  const given = Buffer.from(sig);
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
  try {
    const payload = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (!payload.exp || Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

function getAuthUser(req) {
  const authHeader = req.headers['authorization'] || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const payload = verifyToken(token);
  if (!payload || !payload.id) return null;
  const user = db.prepare('SELECT id, name, email, business_unit, department, role, is_active, login_count, last_login_at, token_version FROM users WHERE id = ?').get(payload.id);
  if (!user || !user.is_active) return null;
  if ((payload.tv || 0) !== (user.token_version || 0)) return null;
  delete user.token_version;
  return user;
}

function httpError(status, message) {
  const e = new Error(message);
  e.status = status;
  return e;
}

function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const declared = parseInt(req.headers['content-length'], 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      req.resume();
      return reject(httpError(413, 'Request is too large'));
    }
    const chunks = [];
    let size = 0;
    let failed = false;
    req.on('data', chunk => {
      if (failed) return;
      size += chunk.length;
      if (size > maxBytes) {
        failed = true;
        reject(httpError(413, 'Request is too large'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => { if (!failed) resolve(Buffer.concat(chunks).toString('utf8')); });
    req.on('error', err => { if (!failed) { failed = true; reject(err); } });
  });
}

async function readJsonBody(req, maxBytes = JSON_LIMIT_BYTES) {
  const body = await readBody(req, maxBytes);
  try {
    const parsed = JSON.parse(body || '{}');
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error();
    return parsed;
  } catch {
    throw httpError(400, 'Invalid request body');
  }
}

function sendJson(res, status, data) {
  if (res.headersSent) return;
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store, no-cache, must-revalidate'
  };
  if (status === 413) headers['Connection'] = 'close';
  res.writeHead(status, headers);
  res.end(JSON.stringify(data));
}

// Known problems (bad input, too large) are reported; anything else is logged
// here and the browser gets a generic message.
function sendError(res, err, where) {
  if (err && err.status && err.status < 500) return sendJson(res, err.status, { error: err.message });
  console.error(`  [${where}] ${err && err.message ? err.message : err}`);
  return sendJson(res, 500, { error: 'Server error. Please try again.' });
}

// Safe schema migration for existing DBs
const userCols = db.prepare('PRAGMA table_info(users)').all().map(c => c.name);
if (!userCols.includes('business_unit')) db.exec("ALTER TABLE users ADD COLUMN business_unit TEXT NOT NULL DEFAULT ''");
if (!userCols.includes('department')) db.exec("ALTER TABLE users ADD COLUMN department TEXT NOT NULL DEFAULT ''");
if (!userCols.includes('token_version')) db.exec('ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0');

const calcCols = db.prepare('PRAGMA table_info(calculations)').all().map(c => c.name);
if (!calcCols.includes('rating')) db.exec("ALTER TABLE calculations ADD COLUMN rating REAL");
if (!calcCols.includes('vturn')) db.exec("ALTER TABLE calculations ADD COLUMN vturn REAL");
if (!calcCols.includes('area')) db.exec("ALTER TABLE calculations ADD COLUMN area REAL");
if (!calcCols.includes('area_unit')) db.exec("ALTER TABLE calculations ADD COLUMN area_unit TEXT");
if (!calcCols.includes('is_flux_calculated')) db.exec("ALTER TABLE calculations ADD COLUMN is_flux_calculated INTEGER DEFAULT 0");
if (!calcCols.includes('file_name')) db.exec("ALTER TABLE calculations ADD COLUMN file_name TEXT");
if (!calcCols.includes('ts')) db.exec("ALTER TABLE calculations ADD COLUMN ts TEXT");
if (!calcCols.includes('limbs')) db.exec("ALTER TABLE calculations ADD COLUMN limbs INTEGER DEFAULT 3");
if (!calcCols.includes('flux')) db.exec("ALTER TABLE calculations ADD COLUMN flux TEXT");

// Extra names for the drawing fields, added by an admin ("Lamination Wt" = core weight)
db.exec(`
  CREATE TABLE IF NOT EXISTS field_labels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    field TEXT NOT NULL,
    label TEXT NOT NULL,
    created_by TEXT,
    created_at TEXT NOT NULL
  );
  CREATE UNIQUE INDEX IF NOT EXISTS field_labels_label ON field_labels (label COLLATE NOCASE);
`);
const LABEL_FIELDS = ['cwt', 'nll', 'flux', 'freq', 'rating', 'vturn', 'area'];
const LABEL_FIELD_NAMES = { cwt: 'Core weight', nll: 'No-load loss', flux: 'Flux density', freq: 'Frequency', rating: 'Rating', vturn: 'Volts / Turn', area: 'Net core area' };
const LABELS_PER_FIELD = 50;
const extractor = require('./extractor.js'); // knows the built-in names
// Letters, digits, spaces and a few signs used in drawing captions; 2 - 40 characters.
// Anything else is refused (not silently removed). A trailing . : = - is dropped,
// so "Lamination Wt." and "Lamination Wt" are the same name.
function cleanLabel(value) {
  const t = String(value == null ? '' : value).replace(/\s+/g, ' ').trim().replace(/[\s.:=\-]+$/, '');
  if (t.length < 2 || t.length > 40 || !/[A-Za-z]/.test(t) || !/^[A-Za-z0-9 .,()\/#%&+:\-]+$/.test(t)) return '';
  return t;
}

function audit(req, actor, action, target, details) {
  try {
    db.prepare('INSERT INTO audit_logs (actor_id, actor_email, action, target, details, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .run(actor ? actor.id : null, actor ? actor.email : null, action, target == null ? null : String(target).slice(0, 200),
        details == null ? null : String(details).slice(0, 500), clientIp(req), new Date().toISOString());
  } catch (e) {
    console.error('  [audit] ' + e.message);
  }
}

// Seed initial admin ONLY from environment variables if users table is empty
const userCountRow = db.prepare('SELECT COUNT(*) AS cnt FROM users').get();
if (userCountRow.cnt === 0 && process.env.ADMIN_INIT_EMAIL && process.env.ADMIN_INIT_PASSWORD) {
  const now = new Date().toISOString();
  db.prepare(`
    INSERT INTO users (name, email, business_unit, department, password_hash, role, is_active, login_count, created_at)
    VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?)
  `).run(
    process.env.ADMIN_INIT_NAME || 'Administrator',
    String(process.env.ADMIN_INIT_EMAIL).trim().toLowerCase(),
    'CRGO',
    'IT',
    hashPassword(process.env.ADMIN_INIT_PASSWORD),
    'admin',
    now
  );
  console.log('  [DB] Initialized admin account from environment config.');
}

const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_PER_EMAIL = 5;   // failed attempts per account per 15 min
const LOGIN_MAX_PER_IP = 20;     // failed attempts per address per 15 min

const server = http.createServer(async (req, res) => {
  setSecurityHeaders(req, res);

  // CORS Headers (restricted to configured origin if set; same-origin by default)
  const allowedOrigin = process.env.ALLOWED_ORIGIN;
  if (allowedOrigin) {
    res.setHeader('Access-Control-Allow-Origin', allowedOrigin);
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    res.setHeader('Vary', 'Origin');
  }

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  if (FORCE_HTTPS && !isHttpsRequest(req) && req.headers.host) {
    res.writeHead(301, { Location: `https://${req.headers.host}${req.url}` });
    res.end();
    return;
  }

  let url;
  try {
    url = new URL(req.url, 'http://localhost');
  } catch {
    return sendJson(res, 400, { error: 'Bad request' });
  }
  let rawPath = url.pathname;

  // General per-address cap on API traffic
  if (rawPath.startsWith('/api/')) {
    const wait = hitLimit('api:' + clientIp(req), 600, 60 * 1000);
    if (wait) return tooMany(res, wait);
  }

  // ── AUTH & USER TRACKING APIs ─────────────────────────────────────────
  if (req.method === 'POST' && rawPath === '/api/auth/login') {
    try {
      const { email, password, deviceInfo } = await readJsonBody(req, 16 * 1024);
      const loginEmail = String(email || '').trim().toLowerCase().slice(0, 120);
      if (!loginEmail || !password || typeof password !== 'string' || password.length > 256) {
        return sendJson(res, 400, { error: 'Email and password are required' });
      }
      const ip = clientIp(req);
      const ipKey = 'loginfail:ip:' + ip;
      const emailKey = 'loginfail:email:' + loginEmail;
      if (countHits(ipKey, LOGIN_WINDOW_MS) >= LOGIN_MAX_PER_IP || countHits(emailKey, LOGIN_WINDOW_MS) >= LOGIN_MAX_PER_EMAIL) {
        return tooMany(res, LOGIN_WINDOW_MS / 1000, 'Too many failed sign-in attempts. Please try again in 15 minutes.');
      }
      const user = db.prepare('SELECT * FROM users WHERE LOWER(email) = ?').get(loginEmail);
      const passwordOk = verifyPassword(password, user ? user.password_hash : DUMMY_HASH);
      if (!user || !passwordOk) {
        addHit(ipKey);
        addHit(emailKey);
        audit(req, null, 'login_failed', loginEmail, null);
        return sendJson(res, 401, { error: 'Invalid email or password' });
      }
      if (!user.is_active) {
        return sendJson(res, 403, { error: 'Account is disabled. Contact Admin.' });
      }
      rateBuckets.delete(emailKey);
      const now = new Date().toISOString();
      db.prepare('UPDATE users SET login_count = login_count + 1, last_login_at = ? WHERE id = ?').run(now, user.id);
      db.prepare('INSERT INTO login_logs (user_id, user_email, user_name, auth_method, device_info, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(user.id, user.email, user.name, 'email_password', cleanText(deviceInfo || req.headers['user-agent'] || '', 200), ip, now);

      const token = signToken(user);
      return sendJson(res, 200, {
        token,
        user: {
          id: user.id,
          name: user.name,
          email: user.email,
          business_unit: user.business_unit || '',
          department: user.department || '',
          role: user.role,
          login_count: user.login_count + 1,
          last_login_at: now
        }
      });
    } catch (e) {
      return sendError(res, e, 'login');
    }
  }

  if (req.method === 'GET' && rawPath === '/api/auth/me') {
    const user = getAuthUser(req);
    if (!user) return sendJson(res, 401, { error: 'Unauthorized' });
    return sendJson(res, 200, { user });
  }

  if (req.method === 'GET' && rawPath === '/api/admin/users') {
    const user = getAuthUser(req);
    if (!user || user.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required' });
    // run_count: grade calculations saved by the user (older rows without user_id are matched by email)
    const users = db.prepare(`SELECT u.id, u.name, u.email, u.business_unit, u.department, u.role, u.is_active, u.login_count, u.last_login_at, u.created_at,
      (SELECT COUNT(*) FROM calculations c WHERE c.user_id = u.id OR (c.user_id IS NULL AND lower(c.user_email) = lower(u.email))) AS run_count
      FROM users u ORDER BY u.id ASC`).all();
    const totalCalcs = db.prepare('SELECT COUNT(*) AS cnt FROM calculations').get().cnt;
    const totalLogins = db.prepare('SELECT COUNT(*) AS cnt FROM login_logs').get().cnt;
    return sendJson(res, 200, { users, stats: { totalUsers: users.length, activeUsers: users.filter(u => u.is_active).length, totalLogins, totalCalcs } });
  }

  if (req.method === 'POST' && rawPath === '/api/admin/users') {
    const admin = getAuthUser(req);
    if (!admin || admin.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required' });
    try {
      const { name, email, business_unit, department, password, role } = await readJsonBody(req);
      const newName = cleanText(name, 100);
      const newEmail = cleanEmail(email);
      if (!newName || !newEmail || !password) {
        return sendJson(res, 400, { error: 'Name, a valid official email, and password are required' });
      }
      const pwProblem = passwordProblem(password);
      if (pwProblem) return sendJson(res, 400, { error: pwProblem });
      const existing = db.prepare('SELECT id FROM users WHERE LOWER(email) = ?').get(newEmail);
      if (existing) return sendJson(res, 409, { error: 'User with this email already exists' });
      const userRole = ROLES.includes(role) ? role : 'full';
      const now = new Date().toISOString();
      const info = db.prepare('INSERT INTO users (name, email, business_unit, department, password_hash, role, is_active, login_count, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?)')
        .run(newName, newEmail, cleanText(business_unit, 100), cleanText(department, 100), hashPassword(String(password)), userRole, now);
      audit(req, admin, 'user_create', newEmail, 'role=' + userRole);
      return sendJson(res, 201, { id: Number(info.lastInsertRowid), name: newName, email: newEmail, role: userRole });
    } catch (e) {
      return sendError(res, e, 'user create');
    }
  }

  if (req.method === 'POST' && rawPath === '/api/admin/users/update') {
    const admin = getAuthUser(req);
    if (!admin || admin.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required' });
    try {
      const { id, name, email, business_unit, department, role, password, is_active } = await readJsonBody(req);
      const uid = Number(id);
      const newName = cleanText(name, 100);
      const newEmail = cleanEmail(email);
      if (!Number.isInteger(uid) || uid <= 0 || !newName || !newEmail) {
        return sendJson(res, 400, { error: 'ID, name, and a valid official email are required' });
      }
      const target = db.prepare('SELECT id, email, role, is_active FROM users WHERE id = ?').get(uid);
      if (!target) return sendJson(res, 404, { error: 'User not found' });
      const clash = db.prepare('SELECT id FROM users WHERE LOWER(email) = ? AND id <> ?').get(newEmail, uid);
      if (clash) return sendJson(res, 409, { error: 'User with this email already exists' });
      const userRole = ROLES.includes(role) ? role : 'full';
      const active = is_active ? 1 : 0;
      if (uid === admin.id && userRole !== 'admin') {
        return sendJson(res, 400, { error: 'Cannot remove Admin license from your own account' });
      }
      const changePassword = password && String(password).trim().length > 0;
      if (changePassword) {
        const pwProblem = passwordProblem(password);
        if (pwProblem) return sendJson(res, 400, { error: pwProblem });
      }
      // Changing the password, license or status signs the user out everywhere
      const revoke = changePassword || target.role !== userRole || target.is_active !== active || target.email !== newEmail;
      if (changePassword) {
        db.prepare('UPDATE users SET name=?, email=?, business_unit=?, department=?, role=?, is_active=?, password_hash=? WHERE id=?')
          .run(newName, newEmail, cleanText(business_unit, 100), cleanText(department, 100), userRole, active, hashPassword(String(password)), uid);
      } else {
        db.prepare('UPDATE users SET name=?, email=?, business_unit=?, department=?, role=?, is_active=? WHERE id=?')
          .run(newName, newEmail, cleanText(business_unit, 100), cleanText(department, 100), userRole, active, uid);
      }
      if (revoke) db.prepare('UPDATE users SET token_version = token_version + 1 WHERE id = ?').run(uid);
      audit(req, admin, 'user_update', newEmail, `role=${userRole} active=${active}${changePassword ? ' password_changed' : ''}`);
      if (uid === admin.id && revoke) {
        // keep the admin who made the change signed in on this device
        const fresh = db.prepare('SELECT id, token_version FROM users WHERE id = ?').get(uid);
        return sendJson(res, 200, { ok: true, token: signToken(fresh) });
      }
      return sendJson(res, 200, { ok: true });
    } catch (e) {
      return sendError(res, e, 'user update');
    }
  }

  if (req.method === 'POST' && rawPath === '/api/admin/users/delete') {
    const admin = getAuthUser(req);
    if (!admin || admin.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required' });
    try {
      const { id } = await readJsonBody(req);
      const uid = Number(id);
      if (!Number.isInteger(uid) || uid <= 0) return sendJson(res, 400, { error: 'User ID is required' });
      if (uid === admin.id) {
        return sendJson(res, 400, { error: 'Cannot delete your own admin account' });
      }
      const target = db.prepare('SELECT email FROM users WHERE id = ?').get(uid);
      db.prepare('DELETE FROM users WHERE id = ?').run(uid);
      if (target) audit(req, admin, 'user_delete', target.email, null);
      return sendJson(res, 200, { ok: true });
    } catch (e) {
      return sendError(res, e, 'user delete');
    }
  }

  if (req.method === 'PATCH' && rawPath === '/api/admin/users/toggle') {
    const admin = getAuthUser(req);
    if (!admin || admin.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required' });
    try {
      const { id, is_active } = await readJsonBody(req);
      const uid = Number(id);
      if (!Number.isInteger(uid) || uid <= 0) return sendJson(res, 400, { error: 'User ID is required' });
      if (uid === admin.id && !is_active) {
        return sendJson(res, 400, { error: 'Cannot disable your own admin account' });
      }
      db.prepare('UPDATE users SET is_active = ?, token_version = token_version + 1 WHERE id = ?').run(is_active ? 1 : 0, uid);
      audit(req, admin, is_active ? 'user_enable' : 'user_disable', String(uid), null);
      return sendJson(res, 200, { ok: true });
    } catch (e) {
      return sendError(res, e, 'user toggle');
    }
  }

  if (req.method === 'GET' && rawPath === '/api/labels') {
    const user = getAuthUser(req);
    if (!user) return sendJson(res, 401, { error: 'Unauthorized' });
    const labels = db.prepare('SELECT id, field, label FROM field_labels ORDER BY field, label COLLATE NOCASE').all();
    return sendJson(res, 200, { labels });
  }

  if (req.method === 'POST' && rawPath === '/api/labels') {
    // adding a name: admin and full licence (limited users only view)
    const admin = getAuthUser(req);
    if (!admin) return sendJson(res, 401, { error: 'Unauthorized' });
    if (admin.role !== 'admin' && admin.role !== 'full') return sendJson(res, 403, { error: 'Your licence can only view the names' });
    try {
      const body = await readJsonBody(req);
      const field = String(body.field || '');
      if (!LABEL_FIELDS.includes(field)) return sendJson(res, 400, { error: 'Unknown field' });
      const label = cleanLabel(body.label);
      if (!label) return sendJson(res, 400, { error: 'Name: 2 - 40 characters, letters, digits and . , ( ) / # % & + : - only' });
      // never twice: not a built-in name of any field, not already added (to any field)
      const builtIn = LABEL_FIELDS.find(f => extractor.knowsLabel(f, label));
      if (builtIn) return sendJson(res, 409, { error: '"' + label + '" is already built in for ' + LABEL_FIELD_NAMES[builtIn] });
      const same = db.prepare('SELECT field FROM field_labels WHERE label = ? COLLATE NOCASE').get(label);
      if (same) return sendJson(res, 409, { error: '"' + label + '" is already added for ' + (LABEL_FIELD_NAMES[same.field] || same.field) });
      const count = db.prepare('SELECT COUNT(*) AS n FROM field_labels WHERE field = ?').get(field).n;
      if (count >= LABELS_PER_FIELD) return sendJson(res, 400, { error: 'Up to ' + LABELS_PER_FIELD + ' names per field' });
      const r = db.prepare('INSERT INTO field_labels (field, label, created_by, created_at) VALUES (?, ?, ?, ?)')
        .run(field, label, admin.email, new Date().toISOString());
      audit(req, admin, 'label_add', field, label);
      return sendJson(res, 201, { ok: true, id: Number(r.lastInsertRowid) });
    } catch (e) {
      return sendError(res, e, 'label add');
    }
  }

  if (req.method === 'POST' && rawPath === '/api/admin/labels/delete') {
    const admin = getAuthUser(req);
    if (!admin || admin.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required' });
    try {
      const { id } = await readJsonBody(req);
      const lid = Number(id);
      if (!Number.isInteger(lid) || lid <= 0) return sendJson(res, 400, { error: 'Name ID is required' });
      const row = db.prepare('SELECT field, label FROM field_labels WHERE id = ?').get(lid);
      if (!row) return sendJson(res, 404, { error: 'Not found' });
      db.prepare('DELETE FROM field_labels WHERE id = ?').run(lid);
      audit(req, admin, 'label_delete', row.field, row.label);
      return sendJson(res, 200, { ok: true });
    } catch (e) {
      return sendError(res, e, 'label delete');
    }
  }

  if (req.method === 'POST' && rawPath === '/api/calculations') {
    const user = getAuthUser(req);
    if (!user) return sendJson(res, 401, { error: 'Unauthorized' });
    if (user.role === 'limited') return sendJson(res, 403, { error: 'Your license does not allow saving calculations' });
    const wait = hitLimit('calc:' + user.id, 60, 60 * 1000);
    if (wait) return tooMany(res, wait);
    try {
      const b = await readJsonBody(req);
      const built = buildCalculation(b);
      if (built.error) return sendJson(res, 400, { error: built.error });
      const c = built.row;
      const now = new Date().toISOString();
      const ts = cleanTs(b.ts) || now;
      const result = { grade: c.grade, wkg: c.wkg, bf: c.bf, ts };
      if (b.isEdit && user.role === 'admin' && cleanTs(b.ts)) {
        const upd = db.prepare(`
          UPDATE calculations
          SET ref_no=?, cust_name=?, grade=?, wkg=?, bf=?, core_wt=?, nll=?, freq=?, flux=?, rating=?, vturn=?, area=?, area_unit=?, is_flux_calculated=?, file_name=?, limbs=?
          WHERE ts=?
        `).run(
          c.refNo, c.custName, c.grade, c.wkg, c.bf, c.coreWt, c.nll, c.freq, c.flux,
          c.rating, c.vturn, c.area, c.areaUnit, c.isFluxCalculated, c.fileName, c.limbs, ts
        );
        if (upd.changes > 0) {
          audit(req, user, 'calculation_edit', ts, `${c.refNo || ''} ${c.grade}`);
          return sendJson(res, 200, { ok: true, updated: true, ...result });
        }
      }
      db.prepare(`
        INSERT INTO calculations (user_id, user_email, user_name, ref_no, cust_name, grade, wkg, bf, core_wt, nll, freq, flux, rating, vturn, area, area_unit, is_flux_calculated, file_name, limbs, ts, device_info, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        user.id, user.email, user.name,
        c.refNo, c.custName, c.grade, c.wkg, c.bf, c.coreWt, c.nll, c.freq, c.flux,
        c.rating, c.vturn, c.area, c.areaUnit, c.isFluxCalculated, c.fileName, c.limbs, ts,
        cleanText(b.deviceInfo || req.headers['user-agent'] || '', 200),
        now
      );
      return sendJson(res, 201, { ok: true, ...result });
    } catch (e) {
      return sendError(res, e, 'calculation save');
    }
  }

  if (req.method === 'POST' && rawPath === '/api/calculations/delete') {
    const user = getAuthUser(req);
    if (!user || user.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required' });
    try {
      const { id, ts } = await readJsonBody(req);
      const rowId = Number(id);
      if (Number.isInteger(rowId) && rowId > 0) {
        db.prepare('DELETE FROM calculations WHERE id = ?').run(rowId);
        audit(req, user, 'calculation_delete', 'id=' + rowId, null);
      } else if (ts) {
        db.prepare('DELETE FROM calculations WHERE ts = ?').run(String(ts).slice(0, 64));
        audit(req, user, 'calculation_delete', 'ts=' + String(ts).slice(0, 64), null);
      }
      return sendJson(res, 200, { ok: true });
    } catch (e) {
      return sendError(res, e, 'calculation delete');
    }
  }

  if (req.method === 'GET' && rawPath === '/api/calculations') {
    const user = getAuthUser(req);
    if (!user) return sendJson(res, 401, { error: 'Unauthorized' });
    const rows = user.role === 'admin'
      ? db.prepare('SELECT * FROM calculations ORDER BY id DESC LIMIT 500').all()
      : db.prepare('SELECT * FROM calculations WHERE user_id = ? ORDER BY id DESC LIMIT 200').all(user.id);
    return sendJson(res, 200, { calculations: rows });
  }

  if (req.method === 'GET' && rawPath === '/api/admin/login-logs') {
    const user = getAuthUser(req);
    if (!user || user.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required' });
    const logs = db.prepare('SELECT * FROM login_logs ORDER BY id DESC LIMIT 100').all();
    return sendJson(res, 200, { logs });
  }

  if (req.method === 'GET' && rawPath === '/api/admin/audit-logs') {
    const user = getAuthUser(req);
    if (!user || user.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required' });
    const logs = db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200').all();
    return sendJson(res, 200, { logs });
  }

  if (req.method === 'GET' && rawPath.startsWith('/api/cert/')) {
    const user = getAuthUser(req);
    if (!user) return sendJson(res, 401, { error: 'Login required' });
    let name = '';
    try { name = decodeURIComponent(rawPath.slice('/api/cert/'.length)); } catch { name = ''; }
    const filePath = certPath(name);
    if (!filePath) return sendJson(res, 404, { error: 'Not found' });
    fs.stat(filePath, (err, stats) => {
      if (err || !stats.isFile()) return sendJson(res, 404, { error: 'Not found' });
      res.writeHead(200, {
        'Content-Type': 'application/pdf',
        'Content-Length': stats.size,
        'Cache-Control': 'private, no-store'
      });
      fs.createReadStream(filePath).pipe(res);
    });
    return;
  }

  // Health check for hosting platforms / load balancers
  if (req.method === 'GET' && rawPath === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
    res.end('ok');
    return;
  }

  if (rawPath.startsWith('/api/')) {
    return sendJson(res, 404, { error: 'Not found' });
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { 'Content-Type': 'text/plain', Allow: 'GET, HEAD' });
    res.end('Method Not Allowed');
    return;
  }

  if (rawPath === '/' || rawPath === '') {
    rawPath = '/index.html';
  }

  // Serve ONLY the public frontend files. Everything else (.env, data/, server.js,
  // certificates, docs, backups, ...) returns 404 and is never read from disk.
  let decodedPath;
  try {
    decodedPath = decodeURIComponent(rawPath);
  } catch {
    decodedPath = '';
  }
  const relPath = decodedPath.replace(/^\/+/, '');
  if (!isPublicFile(relPath)) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('404 Not Found');
    return;
  }
  const filePath = path.join(ROOT, relPath);

  fs.stat(filePath, (err, stats) => {
    if (err || !stats.isFile()) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('404 Not Found');
      return;
    }

    const ext = path.extname(filePath).toLowerCase();
    const headers = { 'Content-Type': mimeTypes[ext] || 'application/octet-stream' };
    // Page and service worker must always be revalidated so fixes reach users at once
    if (relPath === 'index.html' || relPath === 'sw.js') headers['Cache-Control'] = 'no-cache';
    res.writeHead(200, headers);
    if (req.method === 'HEAD') return res.end();
    fs.createReadStream(filePath).pipe(res);
  });
});

// Slow or stuck connections are closed instead of holding the server
server.headersTimeout = 20 * 1000;
server.requestTimeout = 5 * 60 * 1000;
server.keepAliveTimeout = 5 * 1000;
server.maxHeadersCount = 100;

// Listen on all network interfaces (0.0.0.0)
server.listen(PORT, '0.0.0.0', () => {
  console.log('\n  KRYFS Grade Calculator of CRGO - Local Server');
  console.log('  ===================================================');
  console.log(`  Local URL:   http://localhost:${PORT}/`);

  // Find local IP address
  const os = require('os');
  const interfaces = os.networkInterfaces();
  for (const name of Object.keys(interfaces)) {
    for (const net of interfaces[name]) {
      if (net.family === 'IPv4' && !net.internal) {
        console.log(`  Network URL: http://${net.address}:${PORT}/`);
      }
    }
  }
  console.log('\n  Press Ctrl+C to stop the server.\n');

  // Open default browser only when --open flag is passed
  if (process.argv.includes('--open')) {
    const { exec } = require('child_process');
    const startCmd = process.platform === 'win32' ? 'start' : process.platform === 'darwin' ? 'open' : 'xdg-open';
    exec(`${startCmd} http://localhost:${PORT}/`);
  }
});
