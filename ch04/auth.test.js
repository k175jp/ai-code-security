// 第4章：認証・セッションの落とし穴
const { describe, test } = require('node:test');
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

// トークンを付けて /api/me にアクセスする
function getMe(app, token) {
  return request(app).get('/api/me').set('authorization', `Bearer ${token}`);
}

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

// ===== 4-4. ログインの試行回数制限 =====
// ❌ 試行回数の制限がないログイン（このテストでは、いつもパスワードの誤りとして401を返す）
function unlimitedLoginApp() {
  const app = express();
  app.use(express.json());
  app.post('/login', (req, res) => res.status(401).json({ error: 'NG' }));
  return app;
}

// ===== 4-5. セッションCookieとセッション固定 =====
// ❌ AIが書きがちな設定：Cookieの属性がなく、ログインしてもセッションIDを作り直さない
function vulnerableSessionApp() {
  const app = express();
  app.use(session({ secret: 'keyboard cat', resave: false, saveUninitialized: true }));
  app.get('/me', (req, res) => res.json({ userId: req.session.userId ?? null }));
  app.post('/login', (req, res) => {
    req.session.userId = 1; // 同じセッションIDのままログイン状態にする
    res.json({ ok: true });
  });
  return app;
}

// ✅ Cookieに属性を付け、ログイン時にセッションIDを作り直す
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

// レスポンスの Set-Cookie から、セッションIDの部分（connect.sid=…）を取り出す
function sessionIdOf(res) {
  const cookie = (res.headers['set-cookie'] || []).find((c) => c.startsWith('connect.sid='));
  return cookie && cookie.split(';')[0];
}

describe('第4章 認証・セッションの落とし穴', () => {
  describe('4-1 パスワードの保存方法が弱い', () => {
    test('❌ 脆弱版：ソルトなしのSHA-256では、同じパスワードが同じ値になってしまう', () => {
      assert.strictEqual(weakHash('password123'), weakHash('password123'));
    });

    test('✅ 修正版：scryptとソルトなら毎回違う値になり、照合もできる', async () => {
      const first = await hashPassword('password123');
      const second = await hashPassword('password123');
      assert.notStrictEqual(first, second); // 同じパスワードでも、保存される値は毎回違う
      assert.strictEqual(await verifyPassword('password123', first), true);
      assert.strictEqual(await verifyPassword('wrong-password', first), false);
    });
  });

  describe('4-2 JWTを「読む」だけで「検証」していない', () => {
    test('❌ 脆弱版：decode だけだと、別のキーで署名したトークンでも通ってしまう', async () => {
      // 攻撃者が自分で作った、role を admin にしたトークン
      const forged = jwt.sign({ sub: '1', role: 'admin' }, 'some-other-key');
      const res = await getMe(vulnerableJwtApp(), forged);
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.role, 'admin'); // 管理者として扱われてしまう
    });

    test('✅ 修正版：verify なら、別のキーで署名したトークン・期限切れのトークン・署名のないトークンを拒否する（401）', async () => {
      const app = fixedJwtApp(SECRET, setupUsers());
      const forged = jwt.sign({ sub: '1', role: 'admin' }, 'some-other-key'); // 別のキーで署名
      const expired = jwt.sign({ sub: '1', exp: Math.floor(Date.now() / 1000) - 60 }, SECRET); // 1分前に期限切れ
      const unsigned = jwt.sign({ sub: '1', role: 'admin' }, null, { algorithm: 'none' }); // 署名なし
      for (const token of [forged, expired, unsigned]) {
        const res = await getMe(app, token);
        assert.strictEqual(res.status, 401);
      }
      // 正しく署名された、期限内のトークンは通る
      const valid = jwt.sign({ sub: '1' }, SECRET, { algorithm: 'HS256', expiresIn: '15m' });
      const res = await getMe(app, valid);
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.userId, 1);
    });

    test('✅ 修正版：ロールはデータベースで確認するので、権限の取り消しがすぐに反映される', async () => {
      const db = setupUsers();
      const app = fixedJwtApp(SECRET, db);
      // 管理者だったときに発行されたトークン（role も入っているが、使われない）
      const token = jwt.sign({ sub: '9', role: 'admin' }, SECRET, { algorithm: 'HS256', expiresIn: '15m' });
      const before = await getMe(app, token);
      assert.strictEqual(before.body.role, 'admin');
      // 管理者の権限を取り消すと、同じトークンでもすぐに一般ユーザとして扱われる
      db.prepare("UPDATE users SET role = 'user' WHERE id = 9").run();
      const after = await getMe(app, token);
      assert.strictEqual(after.body.role, 'user');
    });
  });

  describe('4-3 ログイン失敗時のメッセージで、登録の有無がわかる', () => {
    test('❌ 脆弱版：レスポンスの違いで、登録済みのメールアドレスかどうかがわかってしまう', async () => {
      const app = vulnerableLoginApp();
      const registered = await request(app).post('/login').send({ email: 'alice@example.com', password: 'x' });
      const unregistered = await request(app).post('/login').send({ email: 'nobody@example.com', password: 'x' });
      assert.notStrictEqual(registered.body.error, unregistered.body.error); // メッセージが違ってしまう
    });

    test('✅ 修正版：登録済みでも未登録でも、同じレスポンスを返す', async () => {
      const app = fixedLoginApp();
      const registered = await request(app).post('/login').send({ email: 'alice@example.com', password: 'x' });
      const unregistered = await request(app).post('/login').send({ email: 'nobody@example.com', password: 'x' });
      assert.strictEqual(registered.body.error, unregistered.body.error);
      assert.strictEqual(registered.status, unregistered.status);
    });
  });

  describe('4-4 パスワードを何度でも試せる', () => {
    test('❌ 脆弱版：試行回数の制限がないと、何回失敗しても試し続けられてしまう', async () => {
      const agent = request(unlimitedLoginApp());
      // 20回続けて失敗しても、一度も拒否されない
      for (let i = 0; i < 20; i++) {
        const res = await agent.post('/login').send({});
        assert.strictEqual(res.status, 401);
      }
    });

    test('✅ 修正版：15分間に5回を超えてログインを試すと、拒否される（429）', async () => {
      const app = express();
      app.use(express.json());
      const loginLimiter = rateLimit({
        windowMs: 15 * 60 * 1000, // 15分
        limit: 5, // 同じIPから5回まで
        standardHeaders: 'draft-8',
        legacyHeaders: false,
      });
      // このテストでは、ログインは毎回「パスワードの誤り（401）」になる
      app.post('/login', loginLimiter, (req, res) => res.status(401).json({ error: 'NG' }));

      const agent = request(app);
      // 5回目までは、普通に401が返る
      for (let i = 0; i < 5; i++) {
        const res = await agent.post('/login').send({});
        assert.strictEqual(res.status, 401);
      }
      // 6回目は、試行回数の制限で拒否される
      const blocked = await agent.post('/login').send({});
      assert.strictEqual(blocked.status, 429);
    });
  });

  describe('4-5 セッションCookieの設定とセッションIDの扱い', () => {
    test('❌ 脆弱版：Cookieに Secure・SameSite が付かず、ログイン前のセッションIDのままログイン済みになってしまう', async () => {
      const app = vulnerableSessionApp();
      // ログイン前に発行されたセッションID（攻撃者があらかじめ仕込んだIDだとする）
      const before = await request(app).get('/me');
      const cookie = before.headers['set-cookie'][0];
      assert.doesNotMatch(cookie, /Secure/);
      assert.doesNotMatch(cookie, /SameSite/);
      const sessionId = sessionIdOf(before);
      // 利用者が、そのセッションIDのままログインする
      await request(app).post('/login').set('Cookie', sessionId);
      // ログイン前と同じセッションIDで、ログイン済みとして扱われてしまう
      const me = await request(app).get('/me').set('Cookie', sessionId);
      assert.strictEqual(me.body.userId, 1);
    });

    test('✅ 修正版：Cookieに HttpOnly・Secure・SameSite が付き、ログインでセッションIDが変わる', async () => {
      const app = sessionApp();
      // ログイン前（カートに商品を入れたとき）に、セッションCookieが発行される
      const before = await request(app).post('/cart').set('X-Forwarded-Proto', 'https');
      const cookie = before.headers['set-cookie'][0];
      assert.match(cookie, /HttpOnly/);
      assert.match(cookie, /Secure/);
      assert.match(cookie, /SameSite=Lax/);

      // ログインすると、別のセッションIDに作り直される
      const after = await request(app).post('/login')
        .set('X-Forwarded-Proto', 'https')
        .set('Cookie', sessionIdOf(before));
      assert.ok(sessionIdOf(after));
      assert.notStrictEqual(sessionIdOf(after), sessionIdOf(before));
    });
  });
});
