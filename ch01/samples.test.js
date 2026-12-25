// 本書 第1章に掲載するコード例の動作検証
// 実行: node --test samples.test.js
const { test } = require('node:test');
const assert = require('node:assert');
const express = require('express');
const cors = require('cors');
const Database = require('better-sqlite3');
const request = require('supertest');

// ---- 共通: テスト用DBとダミーのログイン処理 ----
function setupDb() {
  const db = new Database(':memory:');
  db.exec(`
    CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER, body TEXT);
    INSERT INTO notes (id, user_id, body) VALUES (1, 1, 'Aliceのメモ'), (2, 2, 'Bobのメモ');
  `);
  return db;
}
// ヘッダで「誰としてログインしているか」を表すだけのテスト用ミドルウェア
function requireLogin(req, res, next) {
  const id = Number(req.get('x-test-user'));
  if (!id) return res.status(401).json({ error: 'Unauthorized' });
  req.user = { id };
  next();
}

// ---- 例1: 認可の欠落（第1章 脆弱版） ----
function vulnerableApp(db) {
  const app = express();
  app.get('/api/notes/:id', requireLogin, (req, res) => {
    const note = db.prepare('SELECT * FROM notes WHERE id = ?').get(req.params.id);
    res.json(note);
  });
  return app;
}

// ---- 例1: 認可の欠落（第1章 修正版） ----
function fixedApp(db) {
  const app = express();
  app.get('/api/notes/:id', requireLogin, (req, res) => {
    const note = db
      .prepare('SELECT * FROM notes WHERE id = ? AND user_id = ?')
      .get(req.params.id, req.user.id);
    if (!note) return res.status(404).json({ error: 'Not found' });
    res.json(note);
  });
  return app;
}

test('脆弱版: ログイン中のAlice(1)がBob(2)のメモを読めてしまう', async () => {
  const res = await request(vulnerableApp(setupDb()))
    .get('/api/notes/2').set('x-test-user', '1');
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.body.body, 'Bobのメモ');
});

test('修正版: Aliceは自分のメモは読めるが、Bobのメモは404になる', async () => {
  const app = fixedApp(setupDb());
  const own = await request(app).get('/api/notes/1').set('x-test-user', '1');
  assert.strictEqual(own.status, 200);
  assert.strictEqual(own.body.body, 'Aliceのメモ');
  const other = await request(app).get('/api/notes/2').set('x-test-user', '1');
  assert.strictEqual(other.status, 404);
});

test('未ログインはどちらの版でも401', async () => {
  const res = await request(fixedApp(setupDb())).get('/api/notes/1');
  assert.strictEqual(res.status, 401);
});

// ---- 例2: CORSエラーを「消す」ための危険な近道（第1章） ----
test('❌ origin:true + credentials:true は任意のサイトのOriginを許可してしまう', async () => {
  const app = express();
  app.use(cors({ origin: true, credentials: true }));
  app.get('/api/me', (req, res) => res.json({ ok: true }));
  const res = await request(app).get('/api/me').set('Origin', 'https://evil.example');
  assert.strictEqual(res.headers['access-control-allow-origin'], 'https://evil.example');
  assert.strictEqual(res.headers['access-control-allow-credentials'], 'true');
});

test('✅ 許可リスト方式なら、リストにないOriginには許可ヘッダを返さない', async () => {
  const app = express();
  app.use(cors({ origin: ['https://myapp.example'], credentials: true }));
  app.get('/api/me', (req, res) => res.json({ ok: true }));
  const bad = await request(app).get('/api/me').set('Origin', 'https://evil.example');
  assert.strictEqual(bad.headers['access-control-allow-origin'], undefined);
  const good = await request(app).get('/api/me').set('Origin', 'https://myapp.example');
  assert.strictEqual(good.headers['access-control-allow-origin'], 'https://myapp.example');
});
