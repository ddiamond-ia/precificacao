// API da Precificação DD — guarda fichas, cadastros e usuários num banco SQLite.
// Sem dependências externas: usa só módulos do Node 22 (http, crypto, node:sqlite).
'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const PORT = Number(process.env.PORT || 3000);
const DB_PATH = process.env.DB_PATH || '/data/precificacao.db';
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGIN || 'https://ddiamond-ia.github.io')
  .split(',').map(s => s.trim()).filter(Boolean);
const SESSION_HOURS = Number(process.env.SESSION_HOURS || 12);
const MAX_BODY = 2 * 1024 * 1024;
const SHARED_KEYS = ['workshops', 'measures', 'measureEdits', 'stones'];

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY COLLATE NOCASE,
    salt TEXT NOT NULL,
    hash TEXT NOT NULL,
    admin INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE ON UPDATE CASCADE,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS shared (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    updated_by TEXT,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS fichas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    origem TEXT UNIQUE,
    date TEXT NOT NULL,
    name TEXT NOT NULL,
    workshop TEXT NOT NULL,
    cost TEXT NOT NULL,
    price TEXT NOT NULL,
    data TEXT,
    created_by TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

// ---------- senhas e sessões ----------
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
  return { salt, hash };
}
function checkPassword(password, user) {
  const { hash } = hashPassword(password, user.salt);
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(user.hash, 'hex'));
}
function validPassword(value) {
  return typeof value === 'string' && [...value].length >= 6 && [...value].length <= 128
    && /\p{L}/u.test(value) && /\p{N}/u.test(value) && /[\p{P}\p{S}]/u.test(value) && !/[\s\p{C}]/u.test(value);
}
function validUsername(value) {
  return typeof value === 'string' && value.trim().length > 0 && value.trim().length <= 80;
}
const sha = t => crypto.createHash('sha256').update(t).digest('hex');

function createSession(username) {
  const token = crypto.randomBytes(32).toString('base64url');
  db.prepare('INSERT INTO sessions (token_hash, username, expires_at) VALUES (?, ?, ?)')
    .run(sha(token), username, Date.now() + SESSION_HOURS * 3600e3);
  return token;
}
function sessionUser(req) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return null;
  const tokenHash = sha(auth.slice(7));
  const row = db.prepare(`SELECT s.expires_at, u.username, u.admin FROM sessions s
    JOIN users u ON u.username = s.username WHERE s.token_hash = ?`).get(tokenHash);
  if (!row) return null;
  if (row.expires_at < Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    return null;
  }
  db.prepare('UPDATE sessions SET expires_at = ? WHERE token_hash = ?')
    .run(Date.now() + SESSION_HOURS * 3600e3, tokenHash);
  return { username: row.username, admin: !!row.admin, tokenHash };
}

// administrador inicial (somente se o banco ainda não tiver usuários)
(function bootstrapAdmin() {
  const count = db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
  if (count > 0) return;
  const password = process.env.ADMIN_PASSWORD;
  const username = (process.env.ADMIN_USER || 'admin').trim();
  if (!password) { console.warn('Nenhum usuário cadastrado: defina ADMIN_PASSWORD para criar o administrador.'); return; }
  if (!validPassword(password)) { console.error('ADMIN_PASSWORD inválida: use 6+ caracteres com letra, número e símbolo, sem espaços.'); return; }
  const { salt, hash } = hashPassword(password);
  db.prepare('INSERT INTO users (username, salt, hash, admin) VALUES (?, ?, ?, 1)').run(username, salt, hash);
  console.log(`Administrador "${username}" criado.`);
})();

// limite de tentativas de login: 8 falhas a cada 15 min por IP
const attempts = new Map();
function tooManyAttempts(ip) {
  const now = Date.now();
  const list = (attempts.get(ip) || []).filter(t => now - t < 15 * 60e3);
  attempts.set(ip, list);
  return list.length >= 8;
}
function recordFailure(ip) { (attempts.get(ip) || attempts.set(ip, []).get(ip)).push(Date.now()); }

// ---------- cotação do dia ----------
let quoteCache = null;
async function getQuote() {
  if (quoteCache && Date.now() - quoteCache.fetched < 10 * 60e3) return quoteCache.data;
  const OZ = 31.1034768;
  const res = await fetch('https://economia.awesomeapi.com.br/json/last/USD-BRL,XAU-USD', {
    headers: { 'user-agent': 'precificacao-dd' }, signal: AbortSignal.timeout(8000)
  });
  if (!res.ok) throw new Error('cotação indisponível: HTTP ' + res.status);
  const json = await res.json();
  const usd = Number(json.USDBRL?.bid);
  const xauUsd = Number(json.XAUUSD?.bid);
  if (!(usd > 0) || !(xauUsd > 0)) throw new Error('cotação incompleta');
  const stamp = json.USDBRL.create_date || new Date().toISOString();
  const data = {
    usd: Math.round(usd * 10000) / 10000,
    ouroGrama: Math.round((xauUsd * usd / OZ) * 100) / 100,
    ouroOncaUsd: xauUsd,
    fonte: 'AwesomeAPI (dólar comercial e ouro spot XAU/USD)',
    atualizadoEm: stamp
  };
  quoteCache = { fetched: Date.now(), data };
  return data;
}

// ---------- HTTP ----------
function send(res, status, body, origin) {
  const headers = {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff'
  };
  if (origin) Object.assign(headers, {
    'access-control-allow-origin': origin,
    vary: 'Origin'
  });
  res.writeHead(status, headers);
  res.end(body === undefined ? '' : JSON.stringify(body));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => {
      size += c.length;
      if (size > MAX_BODY) { reject(Object.assign(new Error('Conteúdo grande demais.'), { status: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch { reject(Object.assign(new Error('JSON inválido.'), { status: 400 })); }
    });
    req.on('error', reject);
  });
}
const fail = (status, message) => Object.assign(new Error(message), { status });
const str = (v, max = 200) => String(v ?? '').slice(0, max);
function fichaOut(r) {
  return { id: r.id, date: r.date, name: r.name, workshop: r.workshop, cost: r.cost, price: r.price,
    data: r.data ? JSON.parse(r.data) : null, createdBy: r.created_by };
}
function insertFicha(f, username, origem = null) {
  if (!validUsername(f?.name) || !validUsername(f?.workshop)) throw fail(400, 'Ficha sem nome da peça ou ateliê.');
  const data = f.data == null ? null : JSON.stringify(f.data);
  if (data && data.length > 500000) throw fail(413, 'Ficha grande demais.');
  const r = db.prepare(`INSERT INTO fichas (origem, date, name, workshop, cost, price, data, created_by)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(origem) DO NOTHING`).run(
    origem, str(f.date, 20), str(f.name.trim(), 200), str(f.workshop, 120), str(f.cost, 40), str(f.price, 40), data, username);
  return r.changes ? Number(r.lastInsertRowid) : null;
}

async function route(req, url, user) {
  const p = url.pathname.replace(/\/+$/, '');
  const m = req.method;
  const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();

  if (p === '/api/health' && m === 'GET') return [200, { ok: true }];

  if (p === '/api/login' && m === 'POST') {
    if (tooManyAttempts(ip)) throw fail(429, 'Muitas tentativas. Aguarde 15 minutos.');
    const { username, password } = await readBody(req);
    const row = validUsername(username) && typeof password === 'string'
      ? db.prepare('SELECT * FROM users WHERE username = ?').get(username.trim()) : null;
    if (!row || !checkPassword(password, row)) { recordFailure(ip); throw fail(401, 'Nome ou senha incorretos.'); }
    return [200, { token: createSession(row.username), username: row.username, admin: !!row.admin }];
  }

  if (!user) throw fail(401, 'Sessão expirada. Entre novamente.');

  if (p === '/api/logout' && m === 'POST') {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(user.tokenHash);
    return [200, { ok: true }];
  }
  if (p === '/api/me' && m === 'GET') return [200, { username: user.username, admin: user.admin }];

  if (p === '/api/cotacao' && m === 'GET') {
    try { return [200, await getQuote()]; }
    catch (e) { throw fail(502, 'Não foi possível buscar a cotação agora (' + e.message + ').'); }
  }

  // cadastros compartilhados
  if (p === '/api/dados' && m === 'GET') {
    const out = {};
    for (const r of db.prepare('SELECT key, value, version FROM shared').all())
      out[r.key] = { value: JSON.parse(r.value), version: r.version };
    return [200, out];
  }
  const dm = p.match(/^\/api\/dados\/([A-Za-z]+)$/);
  if (dm && m === 'PUT') {
    const key = dm[1];
    if (!SHARED_KEYS.includes(key)) throw fail(404, 'Cadastro desconhecido.');
    const { value, version } = await readBody(req);
    if (value === undefined || typeof value !== 'object') throw fail(400, 'Valor inválido.');
    const json = JSON.stringify(value);
    const current = db.prepare('SELECT version FROM shared WHERE key = ?').get(key);
    const curVersion = current ? current.version : 0;
    if (Number(version || 0) !== curVersion) throw fail(409, 'Este cadastro foi alterado por outra pessoa. A tela foi atualizada; refaça a alteração.');
    db.prepare(`INSERT INTO shared (key, value, version, updated_by, updated_at) VALUES (?, ?, 1, ?, datetime('now'))
      ON CONFLICT(key) DO UPDATE SET value = excluded.value, version = shared.version + 1,
      updated_by = excluded.updated_by, updated_at = excluded.updated_at`).run(key, json, user.username);
    return [200, { version: curVersion + 1 }];
  }

  // fichas
  if (p === '/api/fichas' && m === 'GET')
    return [200, db.prepare('SELECT * FROM fichas ORDER BY id DESC').all().map(fichaOut)];
  if (p === '/api/fichas' && m === 'POST') {
    const id = insertFicha(await readBody(req), user.username);
    return [201, fichaOut(db.prepare('SELECT * FROM fichas WHERE id = ?').get(id))];
  }
  if (p === '/api/fichas/importar' && m === 'POST') {
    const body = await readBody(req);
    if (!Array.isArray(body.fichas)) throw fail(400, 'Lista de fichas inválida.');
    let imported = 0, skipped = 0;
    db.exec('BEGIN');
    try {
      for (const f of body.fichas) {
        const origem = 'local:' + str(body.navegador, 60) + ':' + str(f.id, 40);
        try { insertFicha(f, user.username, origem) ? imported++ : skipped++; } catch { skipped++; }
      }
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    return [200, { imported, skipped }];
  }
  if (p === '/api/fichas' && m === 'DELETE') {
    if (!user.admin) throw fail(403, 'Só o administrador pode limpar todas as fichas.');
    db.prepare('DELETE FROM fichas').run();
    return [200, { ok: true }];
  }
  const fm = p.match(/^\/api\/fichas\/(\d+)$/);
  if (fm && m === 'DELETE') {
    const r = db.prepare('DELETE FROM fichas WHERE id = ?').run(Number(fm[1]));
    if (!r.changes) throw fail(404, 'Ficha não encontrada.');
    return [200, { ok: true }];
  }

  // usuários (somente administrador)
  if (p.startsWith('/api/usuarios')) {
    if (!user.admin) throw fail(403, 'Acesso restrito ao administrador.');
    if (p === '/api/usuarios' && m === 'GET')
      return [200, db.prepare('SELECT username, admin FROM users ORDER BY admin DESC, username').all()
        .map(u => ({ username: u.username, admin: !!u.admin }))];
    if (p === '/api/usuarios' && m === 'POST') {
      const { username, password } = await readBody(req);
      if (!validUsername(username)) throw fail(400, 'Informe o nome.');
      if (!validPassword(password)) throw fail(400, 'A senha deve ter pelo menos 6 caracteres, com letra, número e símbolo, sem espaços.');
      if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(username.trim())) throw fail(409, 'Já existe um usuário com esse nome.');
      const { salt, hash } = hashPassword(password);
      db.prepare('INSERT INTO users (username, salt, hash, admin) VALUES (?, ?, ?, 0)').run(username.trim(), salt, hash);
      return [201, { ok: true }];
    }
    const um = p.match(/^\/api\/usuarios\/([^/]+)(\/senha)?$/);
    if (um) {
      const target = decodeURIComponent(um[1]);
      const row = db.prepare('SELECT * FROM users WHERE username = ?').get(target);
      if (!row) throw fail(404, 'Usuário não encontrado.');
      if (um[2] && m === 'PUT') {
        const { password } = await readBody(req);
        if (!validPassword(password)) throw fail(400, 'A senha deve ter pelo menos 6 caracteres, com letra, número e símbolo, sem espaços.');
        const { salt, hash } = hashPassword(password);
        db.prepare('UPDATE users SET salt = ?, hash = ? WHERE username = ?').run(salt, hash, row.username);
        db.prepare('DELETE FROM sessions WHERE username = ? AND token_hash <> ?').run(row.username, user.tokenHash);
        return [200, { ok: true }];
      }
      if (!um[2] && m === 'DELETE') {
        if (row.admin) throw fail(400, 'O administrador não pode ser excluído.');
        db.prepare('DELETE FROM users WHERE username = ?').run(row.username);
        return [200, { ok: true }];
      }
    }
  }
  throw fail(404, 'Rota não encontrada.');
}

const server = http.createServer(async (req, res) => {
  const origin = ALLOWED_ORIGINS.includes(req.headers.origin) ? req.headers.origin : null;
  if (req.method === 'OPTIONS') {
    res.writeHead(origin ? 204 : 403, origin ? {
      'access-control-allow-origin': origin,
      'access-control-allow-methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'access-control-allow-headers': 'authorization, content-type',
      'access-control-max-age': '600',
      vary: 'Origin'
    } : {});
    return res.end();
  }
  try {
    const url = new URL(req.url, 'http://localhost');
    const user = sessionUser(req);
    const [status, body] = await route(req, url, user);
    send(res, status, body, origin);
  } catch (e) {
    const status = e.status || 500;
    if (status === 500) console.error(e);
    send(res, status, { erro: status === 500 ? 'Erro interno.' : e.message }, origin);
  }
});

setInterval(() => db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(Date.now()), 3600e3).unref();
server.listen(PORT, () => console.log('API da Precificação DD na porta ' + PORT));
