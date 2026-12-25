// 本書 第1章に掲載するコード例の動作検証
// 実行: node --test samples.test.js
const { describe, test } = require('node:test');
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

// テスト用のユーザ（x-test-user ヘッダに入れる値）。メモ1は Alice、メモ2は Bob のもの
const ALICE = '1';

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

describe('第1章 なぜAIは脆弱なコードを書いてしまうのか', () => {
  describe('理由2 「見えない要件」はコードに現れない', () => {
    test('❌ 脆弱版：ログイン中のAliceが、Bobのメモを読めてしまう', async () => {
      const res = await request(vulnerableApp(setupDb()))
        .get('/api/notes/2') // Bobのメモ
        .set('x-test-user', ALICE); // Alice としてアクセス
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.body, 'Bobのメモ'); // Bobのメモが返ってきてしまう
    });

    test('✅ 修正版：Aliceは自分のメモは読めるが、Bobのメモは読めない（404）', async () => {
      const app = fixedApp(setupDb());
      const own = await request(app).get('/api/notes/1').set('x-test-user', ALICE);
      assert.strictEqual(own.status, 200);
      assert.strictEqual(own.body.body, 'Aliceのメモ');
      const other = await request(app).get('/api/notes/2').set('x-test-user', ALICE);
      assert.strictEqual(other.status, 404);
    });

    test('✅ 修正版：ログインしていないと、メモを読めない（401）', async () => {
      const res = await request(fixedApp(setupDb())).get('/api/notes/1'); // x-test-user を付けない
      assert.strictEqual(res.status, 401);
    });
  });

  describe('理由5 エラーを「消す」ための危険な近道', () => {
    test('❌ 脆弱版：origin: true と credentials: true で、どのサイトのOriginも許可してしまう', async () => {
      const app = express();
      app.use(cors({ origin: true, credentials: true }));
      app.get('/api/me', (req, res) => res.json({ ok: true }));
      // 攻撃者のサイトからのリクエストにも、「読み取ってよい」という許可のヘッダを返してしまう
      const res = await request(app).get('/api/me').set('Origin', 'https://evil.example');
      assert.strictEqual(res.headers['access-control-allow-origin'], 'https://evil.example');
      assert.strictEqual(res.headers['access-control-allow-credentials'], 'true');
    });

    test('✅ 修正版：許可リストにないサイトには許可のヘッダを返さず、自分のサイトには返す', async () => {
      const app = express();
      app.use(cors({ origin: ['https://myapp.example'], credentials: true }));
      app.get('/api/me', (req, res) => res.json({ ok: true }));
      const evil = await request(app).get('/api/me').set('Origin', 'https://evil.example');
      assert.strictEqual(evil.headers['access-control-allow-origin'], undefined);
      const own = await request(app).get('/api/me').set('Origin', 'https://myapp.example');
      assert.strictEqual(own.headers['access-control-allow-origin'], 'https://myapp.example');
    });
  });
});
