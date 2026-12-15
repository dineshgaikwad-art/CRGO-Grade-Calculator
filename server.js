const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, 'data');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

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

// Port: set PORT=xxxx in .env to change it (e.g. if 8999 is taken on the server)
const PORT = parseInt(process.env.PORT, 10) || 8999;

const mimeTypes = {
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css',
  '.js': 'application/javascript',
  '.json': 'application/json',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.pdf': 'application/pdf',
  '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  '.xls': 'application/vnd.ms-excel',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2'
};

let GoogleGenerativeAI = null;
try {
  GoogleGenerativeAI = require('@google/generative-ai').GoogleGenerativeAI;
} catch (e) {
  // Graceful fallback if @google/generative-ai npm package is not installed
}

const GEMINI_MODELS = ['gemini-3.5-flash-lite', 'gemini-3.5-flash', 'gemini-3.8-flash'];

function callGeminiSingleModel(modelName, apiKey, promptText, base64Data, mimeType, generationConfig) {
  return new Promise((resolve, reject) => {
    const https = require('https');
    const postBody = {
      contents: [{
        parts: [
          { text: promptText },
          { inlineData: { mimeType: mimeType || 'image/png', data: base64Data } }
        ]
      }]
    };
    if (generationConfig) {
      postBody.generationConfig = generationConfig;
    }
    const postData = JSON.stringify(postBody);

    const options = {
      hostname: 'generativelanguage.googleapis.com',
      path: `/v1beta/models/${modelName}:generateContent`,
      method: 'POST',
      headers: {
        'x-goog-api-key': apiKey, // header, not URL, so the key never shows up in logs
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(postData)
      }
    };

    const req = https.request(options, (res) => {
      let resBody = '';
      res.on('data', chunk => { resBody += chunk; });
      res.on('end', () => {
        try {
          const respJson = JSON.parse(resBody);
          if (respJson.error) return reject(new Error(`${modelName}: ${respJson.error.message || 'Gemini API Error'}`));
          const text = respJson.candidates?.[0]?.content?.parts?.[0]?.text;
          if (!text) return reject(new Error(`${modelName}: No response text returned from Gemini API`));
          resolve(text);
        } catch (e) {
          reject(e);
        }
      });
    });

    req.on('error', (e) => reject(e));
    req.write(postData);
    req.end();
  });
}

async function callGeminiRestAPI(apiKey, promptText, base64Data, mimeType, generationConfig) {
  let lastErr = null;
  for (const modelName of GEMINI_MODELS) {
    try {
      return await callGeminiSingleModel(modelName, apiKey, promptText, base64Data, mimeType, generationConfig);
    } catch (err) {
      lastErr = err;
      console.warn(`  [Gemini Fallback] ${err.message}`);
    }
  }
  throw lastErr || new Error('All Gemini models failed');
}

// ── PUBLIC STATIC FILES (ALLOWLIST) ──────────────────────────────────
// Only these files may be downloaded by the browser. Add new frontend files here.
const PUBLIC_FILES = new Set([
  'index.html',
  'sw.js',
  'manifest.json',
  'logo.png',
  'kryfs_logo.png',
  'icon-192.png',
  'icon-512.png'
]);

function isPublicFile(relPath) {
  if (!relPath || relPath.includes('\\') || relPath.includes('\0')) return false;
  return PUBLIC_FILES.has(relPath);
}

// ── VENDOR CERTIFICATES (LOGIN REQUIRED) ─────────────────────────────
// PDFs in ./lmtc are served only through GET /api/cert/<name>.pdf to logged-in users.
const CERT_DIR = path.join(ROOT, 'lmtc');

function certPath(name) {
  // plain file name only: letters, digits, _ - . and space; must end in .pdf; no "..", no hidden files
  if (!/^[A-Za-z0-9_\-. ]+\.pdf$/i.test(name) || name.startsWith('.') || name.includes('..')) return null;
  return path.join(CERT_DIR, name);
}

// ── SQLITE DATABASE (USERS, LOGIN LOGS, CALCULATIONS) ─────────────────
const dbPath = path.join(DATA_DIR, 'kryfs.db');
const db = new DatabaseSync(dbPath);
db.exec(`
  PRAGMA journal_mode = WAL;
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

function verifyPassword(password, stored) {
  const parts = String(stored || '').split(':');
  if (parts.length !== 2) return false;
  const [salt, hash] = parts;
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(derived, 'hex'));
}

function signToken(payload) {
  const data = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + 7 * 24 * 3600 * 1000 })).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update(data).digest('base64url');
  if (sig !== expected) return null;
  try {
    const payload = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (payload.exp && Date.now() > payload.exp) return null;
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
  const user = db.prepare('SELECT id, name, email, business_unit, department, role, is_active, login_count, last_login_at FROM users WHERE id = ?').get(payload.id);
  if (!user || !user.is_active) return null;
  return user;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        resolve(JSON.parse(body || '{}'));
      } catch (e) {
        reject(e);
      }
    });
  });
}

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store, no-cache, must-revalidate'
  });
  res.end(JSON.stringify(data));
}

// Safe schema migration for existing DBs
const userCols = db.prepare('PRAGMA table_info(users)').all().map(c => c.name);
if (!userCols.includes('business_unit')) db.exec("ALTER TABLE users ADD COLUMN business_unit TEXT NOT NULL DEFAULT ''");
if (!userCols.includes('department')) db.exec("ALTER TABLE users ADD COLUMN department TEXT NOT NULL DEFAULT ''");

const calcCols = db.prepare('PRAGMA table_info(calculations)').all().map(c => c.name);
if (!calcCols.includes('rating')) db.exec("ALTER TABLE calculations ADD COLUMN rating REAL");
if (!calcCols.includes('vturn')) db.exec("ALTER TABLE calculations ADD COLUMN vturn REAL");
if (!calcCols.includes('area')) db.exec("ALTER TABLE calculations ADD COLUMN area REAL");
if (!calcCols.includes('area_unit')) db.exec("ALTER TABLE calculations ADD COLUMN area_unit TEXT");
if (!calcCols.includes('is_flux_calculated')) db.exec("ALTER TABLE calculations ADD COLUMN is_flux_calculated INTEGER DEFAULT 0");
if (!calcCols.includes('file_name')) db.exec("ALTER TABLE calculations ADD COLUMN file_name TEXT");
if (!calcCols.includes('ts')) db.exec("ALTER TABLE calculations ADD COLUMN ts TEXT");
if (!calcCols.includes('flux')) db.exec("ALTER TABLE calculations ADD COLUMN flux TEXT");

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

const server = http.createServer(async (req, res) => {
  // CORS Headers (restricted to configured origin if set; same-origin by default)
  const allowedOrigin = process.env.ALLOWED_ORIGIN;
  if (allowedOrigin) {
    res.setHeader('Access-Control-Allow-Origin', allowedOrigin);
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  }

  if (req.method === 'OPTIONS') {
    res.writeHead(200);
    res.end();
    return;
  }

  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  let rawPath = url.pathname;

  // ── AUTH & USER TRACKING APIs ─────────────────────────────────────────
  if (req.method === 'POST' && rawPath === '/api/auth/login') {
    try {
      const { email, password, deviceInfo } = await readJsonBody(req);
      const cleanEmail = String(email || '').trim().toLowerCase();
      if (!cleanEmail || !password) {
        return sendJson(res, 400, { error: 'Email and password are required' });
      }
      const user = db.prepare('SELECT * FROM users WHERE LOWER(email) = ?').get(cleanEmail);
      if (!user || !verifyPassword(password, user.password_hash)) {
        return sendJson(res, 401, { error: 'Invalid email or password' });
      }
      if (!user.is_active) {
        return sendJson(res, 403, { error: 'Account is disabled. Contact Admin.' });
      }
      const now = new Date().toISOString();
      db.prepare('UPDATE users SET login_count = login_count + 1, last_login_at = ? WHERE id = ?').run(now, user.id);
      const ip = req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '';
      db.prepare('INSERT INTO login_logs (user_id, user_email, user_name, auth_method, device_info, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(user.id, user.email, user.name, 'email_password', String(deviceInfo || req.headers['user-agent'] || '').slice(0, 200), String(ip), now);

      const token = signToken({ id: user.id, email: user.email, role: user.role });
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
      return sendJson(res, 500, { error: e.message });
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
    const users = db.prepare('SELECT id, name, email, business_unit, department, role, is_active, login_count, last_login_at, created_at FROM users ORDER BY id ASC').all();
    const totalCalcs = db.prepare('SELECT COUNT(*) AS cnt FROM calculations').get().cnt;
    const totalLogins = db.prepare('SELECT COUNT(*) AS cnt FROM login_logs').get().cnt;
    return sendJson(res, 200, { users, stats: { totalUsers: users.length, activeUsers: users.filter(u => u.is_active).length, totalLogins, totalCalcs } });
  }

  if (req.method === 'POST' && rawPath === '/api/admin/users') {
    const admin = getAuthUser(req);
    if (!admin || admin.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required' });
    try {
      const { name, email, business_unit, department, password, role } = await readJsonBody(req);
      const cleanEmail = String(email || '').trim().toLowerCase();
      if (!name || !cleanEmail || !password) {
        return sendJson(res, 400, { error: 'Name, official email, and password are required' });
      }
      const existing = db.prepare('SELECT id FROM users WHERE LOWER(email) = ?').get(cleanEmail);
      if (existing) return sendJson(res, 409, { error: 'User with this email already exists' });
      const userRole = ['admin', 'full', 'limited'].includes(role) ? role : 'full';
      const now = new Date().toISOString();
      const info = db.prepare('INSERT INTO users (name, email, business_unit, department, password_hash, role, is_active, login_count, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?)')
        .run(String(name).trim(), cleanEmail, String(business_unit || '').trim(), String(department || '').trim(), hashPassword(password), userRole, now);
      return sendJson(res, 201, { id: Number(info.lastInsertRowid), name: String(name).trim(), email: cleanEmail, role: userRole });
    } catch (e) {
      return sendJson(res, 500, { error: e.message });
    }
  }

  if (req.method === 'POST' && rawPath === '/api/admin/users/update') {
    const admin = getAuthUser(req);
    if (!admin || admin.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required' });
    try {
      const { id, name, email, business_unit, department, role, password, is_active } = await readJsonBody(req);
      const uid = Number(id);
      const cleanEmail = String(email || '').trim().toLowerCase();
      if (!uid || !name || !cleanEmail) {
        return sendJson(res, 400, { error: 'ID, name, and official email are required' });
      }
      const userRole = ['admin', 'full', 'limited'].includes(role) ? role : 'full';
      if (uid === admin.id && userRole !== 'admin') {
        return sendJson(res, 400, { error: 'Cannot remove Admin license from your own account' });
      }
      if (password && String(password).trim().length > 0) {
        db.prepare('UPDATE users SET name=?, email=?, business_unit=?, department=?, role=?, is_active=?, password_hash=? WHERE id=?')
          .run(String(name).trim(), cleanEmail, String(business_unit || '').trim(), String(department || '').trim(), userRole, is_active ? 1 : 0, hashPassword(String(password)), uid);
      } else {
        db.prepare('UPDATE users SET name=?, email=?, business_unit=?, department=?, role=?, is_active=? WHERE id=?')
          .run(String(name).trim(), cleanEmail, String(business_unit || '').trim(), String(department || '').trim(), userRole, is_active ? 1 : 0, uid);
      }
      return sendJson(res, 200, { ok: true });
    } catch (e) {
      return sendJson(res, 500, { error: e.message });
    }
  }

  if (req.method === 'POST' && rawPath === '/api/admin/users/delete') {
    const admin = getAuthUser(req);
    if (!admin || admin.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required' });
    try {
      const { id } = await readJsonBody(req);
      const uid = Number(id);
      if (uid === admin.id) {
        return sendJson(res, 400, { error: 'Cannot delete your own admin account' });
      }
      db.prepare('DELETE FROM users WHERE id = ?').run(uid);
      return sendJson(res, 200, { ok: true });
    } catch (e) {
      return sendJson(res, 500, { error: e.message });
    }
  }

  if (req.method === 'PATCH' && rawPath === '/api/admin/users/toggle') {
    const admin = getAuthUser(req);
    if (!admin || admin.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required' });
    try {
      const { id, is_active } = await readJsonBody(req);
      if (Number(id) === admin.id && !is_active) {
        return sendJson(res, 400, { error: 'Cannot disable your own admin account' });
      }
      db.prepare('UPDATE users SET is_active = ? WHERE id = ?').run(is_active ? 1 : 0, Number(id));
      return sendJson(res, 200, { ok: true });
    } catch (e) {
      return sendJson(res, 500, { error: e.message });
    }
  }

  if (req.method === 'POST' && rawPath === '/api/calculations') {
    const user = getAuthUser(req);
    if (!user) return sendJson(res, 401, { error: 'Unauthorized' });
    try {
      const b = await readJsonBody(req);
      const now = new Date().toISOString();
      if (b.isEdit && b.ts && user.role === 'admin') {
        const upd = db.prepare(`
          UPDATE calculations
          SET ref_no=?, cust_name=?, grade=?, wkg=?, bf=?, core_wt=?, nll=?, freq=?, flux=?, rating=?, vturn=?, area=?, area_unit=?, is_flux_calculated=?, file_name=?
          WHERE ts=?
        `).run(
          b.refNo || null, b.custName || null, b.grade || null,
          b.wkg ?? null, b.bf ?? null, b.coreWt ?? null, b.nll ?? null, b.freq ?? null,
          b.flux != null ? String(b.flux) : null,
          b.rating ?? null, b.vturn ?? null, b.area ?? null, b.areaUnit || null,
          b.isFluxCalculated ? 1 : 0, b.fileName || null,
          String(b.ts)
        );
        if (upd.changes > 0) return sendJson(res, 200, { ok: true, updated: true });
      }
      db.prepare(`
        INSERT INTO calculations (user_id, user_email, user_name, ref_no, cust_name, grade, wkg, bf, core_wt, nll, freq, flux, rating, vturn, area, area_unit, is_flux_calculated, file_name, ts, device_info, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        user.id, user.email, user.name,
        b.refNo || null, b.custName || null, b.grade || null,
        b.wkg ?? null, b.bf ?? null, b.coreWt ?? null, b.nll ?? null, b.freq ?? null,
        b.flux != null ? String(b.flux) : null,
        b.rating ?? null, b.vturn ?? null, b.area ?? null, b.areaUnit || null,
        b.isFluxCalculated ? 1 : 0, b.fileName || null, b.ts || now,
        String(b.deviceInfo || req.headers['user-agent'] || '').slice(0, 200),
        now
      );
      return sendJson(res, 201, { ok: true });
    } catch (e) {
      return sendJson(res, 500, { error: e.message });
    }
  }

  if (req.method === 'POST' && rawPath === '/api/calculations/delete') {
    const user = getAuthUser(req);
    if (!user || user.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required' });
    try {
      const { id, ts } = await readJsonBody(req);
      if (id) db.prepare('DELETE FROM calculations WHERE id = ?').run(Number(id));
      else if (ts) db.prepare('DELETE FROM calculations WHERE ts = ?').run(String(ts));
      return sendJson(res, 200, { ok: true });
    } catch (e) {
      return sendJson(res, 500, { error: e.message });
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

  if (req.method === 'POST' && rawPath === '/save_ocr') {
    const user = getAuthUser(req);
    if (!user) return sendJson(res, 401, { error: 'Unauthorized' });
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      fs.writeFileSync(path.join(ROOT, 'ocr_text.txt'), body, 'utf8');
      console.log('  POST /save_ocr - Saved OCR text');
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('Saved');
    });
    return;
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

  if (req.method === 'POST' && rawPath === '/api/extract-diagram') {
    const user = getAuthUser(req);
    if (!user || user.role === 'limited') {
      return sendJson(res, 403, { error: 'Authenticated Full or Admin license required' });
    }
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', async () => {
      try {
        const { imageBase64, mimeType } = JSON.parse(body || '{}');
        const apiKey = process.env.GEMINI_API_KEY;
        if (!apiKey) {
          console.warn('  POST /api/extract-diagram: GEMINI_API_KEY environment variable is missing');
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'GEMINI_API_KEY environment variable is missing' }));
          return;
        }

        let cleanBase64 = imageBase64 || '';
        if (cleanBase64.includes(';base64,')) {
          cleanBase64 = cleanBase64.split(';base64,')[1];
        }

        const promptText = `You are an expert Electrical Transformer Design Engineer inspecting an engineering drawing or datasheet.
Extract the transformer parameters into the exact JSON schema requested.

=== TOP 3 ESSENTIAL MISSION-CRITICAL FIELDS (MUST EXTRACT FIRST) ===
These 3 fields are strictly required for CRGO core grade evaluation. Search exhaustively for them:
1. fluxDensityTesla:
   - Aliases: 'Flux Density', 'Bmax', 'Bm', 'Design Flux Density', 'DESIGNED FLUX DENSITY', 'induction [T]', 'Induktion', 'Operating flux'.
   - Look for values between 1.2 and 2.0 followed by 'T' or 'Tesla' (e.g. 1.699, 1.70, 1.62, 1.54). Also convert Gauss (e.g. 17000 Gauss = 1.7T).
2. coreWeightKg:
   - Aliases: 'TOTAL WEIGHT', 'Total Core Weight', 'Core Weight', 'weight core (kg)', 'Net Core Weight', 'Core Weight in Kgs', 'Total built weight', 'Total core used weight', 'Eisen-Gewicht', 'Active Iron', 'Net weight'.
   - Take the TOTAL core built/assembly weight in kg (e.g. 4162.44, 2256.38, 1809). Ignore single limb/step/yoke sub-weights.
3. noLoadLossWatts:
   - Aliases: 'MAXIMUM CORE LOSSES (Watts)', 'MAXIMUM CORE LOSSES', 'No Load Loss', 'NO LOAD LOSS', 'NLL', 'Po [W]', 'Po W', 'Iron Loss', 'Leerlaufverlust', 'Guar. Losses', 'Maximum core loss', 'Build core losses', 'Core Loss (50Hz) (W)'.
   - Value must be in Watts (e.g. 5794, 2140, 3726, 2200). If given in kW, multiply by 1000.

=== SUPPORTING DATA FIELDS (OPTIONAL / ESTIMATED IF NOT PRINTED) ===
These fields provide supporting engineering context. Return null if not visibly printed:
- ratingKva: 'Rating', 'Capacity', 'kVA', 'MVA', 'Leistung', 'POWER'. (1 MVA = 1000 kVA. Return null for core-only drawings).
- frequencyHz: 'frequency [Hz]', 'Freq', 'f', 'Frequenz'. (Usually 50 or 60).
- voltsPerTurn: 'Uw [V/Wdg]', 'V/T', 'Volts per Turn', 'Et', 'Volt/Turn', 'V/turn'.
- coreAreaCm2: 'core cross-section (dm²)', 'Net Core Area', 'Ai', 'A_net'. (If mm2, divide by 100 for cm2; if dm2, multiply by 100 for cm2).
- refNo: 'W.O.#', 'Drg No', 'Job No', 'ORDER', 'Drawing No', 'Specification No', 'E4/', 'IT-', '2078-CCD'.
- custName: Customer company name visible on drawing title block.
- steelGrade: 'type of steel', 'Core Grade', 'Material', 'Grade' (e.g. 27CG120, 23HP80D, M120-27S).

Rules:
1. Prioritize finding the 3 essential fields (fluxDensityTesla, coreWeightKg, noLoadLossWatts) above all else!
2. If supporting fields are not clearly in the drawing, return null for them. Do NOT invent numbers.
3. Parse European decimal commas as decimal points (e.g., 1,699 = 1.699).
4. Return ONLY valid JSON matching the schema.`;

        const generationConfig = {
          responseMimeType: "application/json",
          responseSchema: {
            type: "OBJECT",
            properties: {
              ratingKva: { type: "NUMBER", nullable: true },
              fluxDensityTesla: { type: "NUMBER", nullable: true },
              coreWeightKg: { type: "NUMBER", nullable: true },
              noLoadLossWatts: { type: "NUMBER", nullable: true },
              frequencyHz: { type: "NUMBER", nullable: true },
              voltsPerTurn: { type: "NUMBER", nullable: true },
              coreAreaCm2: { type: "NUMBER", nullable: true },
              refNo: { type: "STRING", nullable: true },
              custName: { type: "STRING", nullable: true },
              steelGrade: { type: "STRING", nullable: true }
            },
            required: []
          }
        };

        let jsonText = null;
        if (GoogleGenerativeAI) {
          try {
            const genAI = new GoogleGenerativeAI(apiKey);
            const model = genAI.getGenerativeModel({
              model: 'gemini-3.5-flash',
              generationConfig: generationConfig
            });
            const result = await model.generateContent([
              promptText,
              {
                inlineData: {
                  data: cleanBase64,
                  mimeType: mimeType || 'image/png'
                }
              }
            ]);
            jsonText = result.response.text();
          } catch (sdkErr) {
            console.log('  SDK call error, trying REST API fallback:', sdkErr.message);
            jsonText = await callGeminiRestAPI(apiKey, promptText, cleanBase64, mimeType || 'image/png', generationConfig);
          }
        } else {
          jsonText = await callGeminiRestAPI(apiKey, promptText, cleanBase64, mimeType || 'image/png', generationConfig);
        }

        let cleanJsonText = jsonText.replace(/```json\s*/gi, '').replace(/```\s*/gi, '').trim();
        const parsedData = JSON.parse(cleanJsonText);

        console.log('  POST /api/extract-diagram - Extracted via Gemini 1.5 Flash');
        console.log('Gemini Extracted:', parsedData);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(parsedData));
      } catch (err) {
        console.error('  POST /api/extract-diagram error:', err.message);
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err.message }));
      }
    });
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
    console.log(`  404 Blocked: ${rawPath}`);
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('404 Not Found');
    return;
  }
  const filePath = path.join(ROOT, relPath);

  fs.stat(filePath, (err, stats) => {
    if (err || !stats.isFile()) {
      console.log(`  404 Not Found: ${rawPath}`);
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end(`404 Not Found: ${rawPath}`);
      return;
    }

    const ext = path.extname(filePath).toLowerCase();
    const contentType = mimeTypes[ext] || 'application/octet-stream';

    console.log(`  GET ${rawPath}`);
    res.writeHead(200, { 'Content-Type': contentType });
    fs.createReadStream(filePath).pipe(res);
  });
});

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
