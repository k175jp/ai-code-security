// 第4章：認証・セッションの落とし穴
const { test } = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const express = require('express');
const session = require('express-session');
const { rateLimit } = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const request = require('supertest');

// ===== 4-1. パスワードの保存 =====
// ❌ AIが書きがちな「ハッシュ化したつもり」の保存
function weakHash(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

// ✅ Node.js標準の scrypt で、ユーザごとにランダムなソルトを付ける
// パラメータは OWASP Password Storage Cheat Sheet の推奨値（N=2^17, r=8, p=1）
const scrypt = promisify(crypto.scrypt);
const SCRYPT_PARAMS = { N: 2 ** 17, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };
async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(password, salt, 64, SCRYPT_PARAMS);
  return `scrypt$${salt.toString('hex')}$${key.toString('hex')}`;
}
async function verifyPassword(password, stored) {
  const [scheme, saltHex, keyHex] = stored.split('$');
  if (scheme !== 'scrypt') return false;
  const expected = Buffer.from(keyHex, 'hex');
  const actual = await scrypt(password, Buffer.from(saltHex, 'hex'), expected.length, SCRYPT_PARAMS);
  return crypto.timingSafeEqual(actual, expected);
}

test('4-1 ❌ ソルトなしSHA-256は、同じパスワードが同じ値になる', () => {
  assert.strictEqual(weakHash('password123'), weakHash('password123'));
});

test('4-1 ✅ scrypt+ソルトは毎回違う値になり、照合はできる', async () => {
  const a = await hashPassword('password123');
  const b = await hashPassword('password123');
  assert.notStrictEqual(a, b);
  assert.strictEqual(await verifyPassword('password123', a), true);
  assert.strictEqual(await verifyPassword('wrong-password', a), false);
});

// ===== 4-2. JWTの検証 =====
const SECRET = 'test-only-secret-do-not-use-in-production-0123456789';

function vulnerableJwtApp() {
  const app = express();
  app.get('/api/me', (req, res) => {
    const token = (req.get('authorization') || '').replace(/^Bearer /, '');
    // ❌ decode は署名を検証しない（中身を読むだけ）
    const payload = jwt.decode(token);
    if (!payload) return res.status(401).json({ error: 'Unauthorized' });
    res.json({ userId: payload.sub, role: payload.role });
  });
  return app;
}

function setupUsers() {
  const db = new Database(':memory:');
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, role TEXT NOT NULL);
    INSERT INTO users (id, role) VALUES (1, 'user'), (9, 'admin');
  `);
  return db;
}

function fixedJwtApp(secret, db) {
  const app = express();
  app.get('/api/me', (req, res) => {
    const token = (req.get('authorization') || '').replace(/^Bearer /, '');
    let payload;
    try {
      // ✅ 署名・有効期限・アルゴリズムを検証する
      payload = jwt.verify(token, secret, { algorithms: ['HS256'] });
    } catch {
      return res.status(401).json({ error: 'Unauthorized' });
    }
    // ✅ ロールはトークンではなく、データベースの最新の値を使う
    const user = db.prepare('SELECT id, role FROM users WHERE id = ?').get(payload.sub);
    if (!user) return res.status(401).json({ error: 'Unauthorized' });
    res.json({ userId: user.id, role: user.role });
  });
  return app;
}

test('4-2 ❌ decode だけだと、別のキーで署名したトークンでも通ってしまう', async () => {
  const forged = jwt.sign({ sub: '1', role: 'admin' }, 'some-other-key');
  const res = await request(vulnerableJwtApp()).get('/api/me').set('authorization', `Bearer ${forged}`);
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.body.role, 'admin');
});

test('4-2 ✅ verify なら、別のキーで署名したトークン・期限切れ・署名なしは401', async () => {
  const app = fixedJwtApp(SECRET, setupUsers());
  const forged = jwt.sign({ sub: '1', role: 'admin' }, 'some-other-key');
  assert.strictEqual((await request(app).get('/api/me').set('authorization', `Bearer ${forged}`)).status, 401);

  const expired = jwt.sign({ sub: '1', exp: Math.floor(Date.now() / 1000) - 60 }, SECRET);
  assert.strictEqual((await request(app).get('/api/me').set('authorization', `Bearer ${expired}`)).status, 401);

  const unsigned = jwt.sign({ sub: '1', role: 'admin' }, null, { algorithm: 'none' });
  assert.strictEqual((await request(app).get('/api/me').set('authorization', `Bearer ${unsigned}`)).status, 401);

  const valid = jwt.sign({ sub: '1', role: 'user' }, SECRET, { algorithm: 'HS256', expiresIn: '15m' });
  const ok = await request(app).get('/api/me').set('authorization', `Bearer ${valid}`);
  assert.strictEqual(ok.status, 200);
  assert.strictEqual(ok.body.userId, 1);
});

test('4-2 ✅ ロールはデータベースで確認するので、権限の取り消しがすぐに反映される', async () => {
  const db = setupUsers();
  const app = fixedJwtApp(SECRET, db);
  // 管理者だったときに発行されたトークン（role も入っているが、使われない）
  const token = jwt.sign({ sub: '9', role: 'admin' }, SECRET, { algorithm: 'HS256', expiresIn: '15m' });
  const before = await request(app).get('/api/me').set('authorization', `Bearer ${token}`);
  assert.strictEqual(before.body.role, 'admin');
  // 管理者の権限を取り消すと、同じトークンでもすぐに一般ユーザとして扱われる
  db.prepare("UPDATE users SET role = 'user' WHERE id = 9").run();
  const after = await request(app).get('/api/me').set('authorization', `Bearer ${token}`);
  assert.strictEqual(after.body.role, 'user');
});

// ===== 4-3. ログイン失敗時のメッセージ =====
const USERS = { 'alice@example.com': 'correct-horse' };

function vulnerableLoginApp() {
  const app = express();
  app.use(express.json());
  app.post('/login', (req, res) => {
    const { email, password } = req.body;
    // ❌ 失敗理由を区別して返してしまう
    if (!USERS[email]) return res.status(401).json({ error: 'このメールアドレスは登録されていません' });
    if (USERS[email] !== password) return res.status(401).json({ error: 'パスワードが違います' });
    res.json({ ok: true });
  });
  return app;
}

function fixedLoginApp() {
  const app = express();
  app.use(express.json());
  app.post('/login', (req, res) => {
    const { email, password } = req.body;
    // ✅ どちらの失敗でも同じメッセージ（実際のアプリでは、ここでパスワードはハッシュで照合する）
    if (!USERS[email] || USERS[email] !== password) {
      return res.status(401).json({ error: 'メールアドレスまたはパスワードが正しくありません' });
    }
    res.json({ ok: true });
  });
  return app;
}

test('4-3 ❌ レスポンスの違いで、登録済みのメールアドレスかどうかがわかってしまう', async () => {
  const app = vulnerableLoginApp();
  const a = await request(app).post('/login').send({ email: 'alice@example.com', password: 'x' });
  const b = await request(app).post('/login').send({ email: 'nobody@example.com', password: 'x' });
  assert.notStrictEqual(a.body.error, b.body.error);
});

test('4-3 ✅ 登録の有無にかかわらず同じレスポンス', async () => {
  const app = fixedLoginApp();
  const a = await request(app).post('/login').send({ email: 'alice@example.com', password: 'x' });
  const b = await request(app).post('/login').send({ email: 'nobody@example.com', password: 'x' });
  assert.strictEqual(a.body.error, b.body.error);
  assert.strictEqual(a.status, b.status);
});

// ===== 4-4. ログインの試行回数制限 =====
test('4-4 ✅ 15分に5回を超えるログイン試行は429になる', async () => {
  const app = express();
  app.use(express.json());
  const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15分
    limit: 5, // 同じIPから5回まで
    standardHeaders: 'draft-8',
    legacyHeaders: false,
  });
  app.post('/login', loginLimiter, (req, res) => res.status(401).json({ error: 'NG' }));

  const agent = request(app);
  for (let i = 0; i < 5; i++) {
    assert.strictEqual((await agent.post('/login').send({})).status, 401);
  }
  assert.strictEqual((await agent.post('/login').send({})).status, 429);
});

// ===== 4-5. セッションCookieとセッション固定 =====
function sessionApp() {
  const app = express();
  app.set('trust proxy', 1); // テストでHTTPSを再現するため（本番ではプロキシ構成に合わせる）
  app.use(express.json());
  app.use(session({
    secret: SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, secure: true, sameSite: 'lax', maxAge: 60 * 60 * 1000 },
  }));
  // ログイン前にもセッションが作られる例（カートなど）
  app.post('/cart', (req, res) => {
    req.session.cart = ['item1'];
    res.json({ ok: true });
  });
  app.post('/login', (req, res, next) => {
    // ✅ ログイン成功時にセッションIDを作り直す
    req.session.regenerate((err) => {
      if (err) return next(err);
      req.session.userId = 1;
      req.session.save((err2) => (err2 ? next(err2) : res.json({ ok: true })));
    });
  });
  return app;
}

function sidOf(res) {
  const cookie = (res.headers['set-cookie'] || []).find((c) => c.startsWith('connect.sid='));
  return cookie && cookie.split(';')[0];
}

test('4-5 ✅ Cookieに HttpOnly / Secure / SameSite が付き、ログインでIDが変わる', async () => {
  const app = sessionApp();
  const before = await request(app).post('/cart').set('X-Forwarded-Proto', 'https');
  const cookie = before.headers['set-cookie'][0];
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /Secure/);
  assert.match(cookie, /SameSite=Lax/);

  const after = await request(app).post('/login')
    .set('X-Forwarded-Proto', 'https')
    .set('Cookie', sidOf(before));
  assert.ok(sidOf(after));
  assert.notStrictEqual(sidOf(after), sidOf(before));
});
