// 第7章：秘密情報・内部情報の漏えい
const { test } = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const express = require('express');
const Database = require('better-sqlite3');
const request = require('supertest');
const { scanDirectory } = require('./check-secrets');

function setupDb() {
  const db = new Database(':memory:');
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT, password_hash TEXT, reset_token TEXT);
    INSERT INTO users VALUES (1, 'Alice', 'alice@example.com', 'scrypt$abc$def', 'tok-123');
  `);
  return db;
}

// ===== 7-3. 必要以上のデータを返す =====
function vulnerableUserApp(db) {
  const app = express();
  // ❌ SELECT * の結果をそのまま返す
  app.get('/api/users/:id', (req, res) => res.json(db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id)));
  return app;
}
function fixedUserApp(db) {
  const app = express();
  // ✅ 画面に必要な列だけを選ぶ
  app.get('/api/users/:id', (req, res) => res.json(db.prepare('SELECT id, name FROM users WHERE id = ?').get(req.params.id)));
  return app;
}

test('7-3 ❌ パスワードハッシュやリセット用トークンまで返ってしまう', async () => {
  const res = await request(vulnerableUserApp(setupDb())).get('/api/users/1');
  assert.ok('password_hash' in res.body);
  assert.ok('reset_token' in res.body);
});

test('7-3 ✅ 必要な項目だけが返る', async () => {
  const res = await request(fixedUserApp(setupDb())).get('/api/users/1');
  assert.deepStrictEqual(Object.keys(res.body).sort(), ['id', 'name']);
});

// ===== 7-4. エラーの中身をそのまま返す =====
function brokenRoute(db) {
  return (req, res, next) => {
    try {
      db.prepare('SELECT * FROM user_secrets_table').all(); // 存在しないテーブル → エラー
      res.json({});
    } catch (err) {
      next(err);
    }
  };
}

function vulnerableErrorApp(db) {
  const app = express();
  app.get('/api/report', brokenRoute(db));
  // ❌ エラーの詳細をそのまま返す
  app.use((err, req, res, next) => res.status(500).json({ error: err.message, stack: err.stack }));
  return app;
}

function fixedErrorApp(db, logs) {
  const app = express();
  app.get('/api/report', brokenRoute(db));
  // ✅ 詳細はサーバのログへ、利用者には問い合わせ用IDだけを返す
  app.use((err, req, res, next) => {
    const errorId = crypto.randomUUID();
    logs.push({ errorId, message: err.message, stack: err.stack }); // 本番では logger.error などでログへ
    res.status(500).json({ error: 'サーバでエラーが発生しました', errorId });
  });
  return app;
}

test('7-4 ❌ テーブル名やファイルの場所がレスポンスに含まれる', async () => {
  const res = await request(vulnerableErrorApp(setupDb())).get('/api/report');
  assert.match(res.text, /user_secrets_table/);
  assert.match(res.text, /secrets\.test\.js/);
});

test('7-4 ✅ レスポンスには内部情報が含まれず、ログには残る', async () => {
  const logs = [];
  const res = await request(fixedErrorApp(setupDb(), logs)).get('/api/report');
  assert.strictEqual(res.status, 500);
  assert.doesNotMatch(res.text, /user_secrets_table|secrets\.test\.js|SqliteError/);
  assert.strictEqual(logs.length, 1);
  assert.strictEqual(logs[0].errorId, res.body.errorId);
});

// ===== 7-5. 公開するファイルに秘密情報が紛れ込んでいないか調べる =====
test('7-5 ✅ ビルド結果のフォルダから、APIキーらしき文字列を見つける', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ch07-dist-'));
  fs.mkdirSync(path.join(dir, 'assets'));
  // ダミーのAPIキー（実在しない値）を、ビルド済みJSに紛れ込ませる
  fs.writeFileSync(
    path.join(dir, 'assets', 'index-abc123.js'),
    'const client=new OpenAI({apiKey:"sk-proj-' + 'X'.repeat(40) + '"});'
  );
  fs.writeFileSync(path.join(dir, 'index.html'), '<html><body>ok</body></html>');
  const findings = scanDirectory(dir);
  assert.strictEqual(findings.length, 1);
  assert.strictEqual(findings[0].rule, 'OpenAI APIキー');
  assert.match(findings[0].file, /index-abc123\.js$/);
});

test('7-5 ✅ 問題がなければ何も見つからない', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ch07-dist-'));
  fs.writeFileSync(path.join(dir, 'app.js'), 'console.log("hello")');
  assert.deepStrictEqual(scanDirectory(dir), []);
});
