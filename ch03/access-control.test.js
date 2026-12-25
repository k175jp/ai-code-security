// 第3章：アクセス制御の不備（認可の欠落）
const { test } = require('node:test');
const assert = require('node:assert');
const express = require('express');
const Database = require('better-sqlite3');
const request = require('supertest');

function setupDb() {
  const db = new Database(':memory:');
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT DEFAULT 'user', bio TEXT DEFAULT '');
    INSERT INTO users (id, name, role) VALUES (1, 'Alice', 'user'), (2, 'Bob', 'user'), (9, 'Admin', 'admin');
    CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER, body TEXT);
    INSERT INTO notes (id, user_id, body) VALUES (1, 1, 'Aliceのメモ'), (2, 2, 'Bobのメモ');
  `);
  return db;
}

// テスト用ログイン：ヘッダのIDでDBからユーザを読み込む
function auth(db) {
  return (req, res, next) => {
    const id = Number(req.get('x-test-user'));
    const user = id && db.prepare('SELECT id, name, role FROM users WHERE id = ?').get(id);
    if (!user) return res.status(401).json({ error: 'Unauthorized' });
    req.user = user;
    next();
  };
}

// ===== 3-1. 閲覧は守られているのに、削除が守られていない =====
function vulnerableDeleteApp(db) {
  const app = express();
  const requireLogin = auth(db);
  app.get('/api/notes/:id', requireLogin, (req, res) => {
    const note = db.prepare('SELECT * FROM notes WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id);
    if (!note) return res.status(404).json({ error: 'Not found' });
    res.json(note);
  });
  // ❌ 後から追加された削除API：所有者チェックがない
  app.delete('/api/notes/:id', requireLogin, (req, res) => {
    db.prepare('DELETE FROM notes WHERE id = ?').run(req.params.id);
    res.status(204).end();
  });
  return app;
}

function fixedDeleteApp(db) {
  const app = express();
  const requireLogin = auth(db);
  // ✅ 削除条件に所有者を含め、消えた件数で判定する
  app.delete('/api/notes/:id', requireLogin, (req, res) => {
    const result = db.prepare('DELETE FROM notes WHERE id = ? AND user_id = ?').run(req.params.id, req.user.id);
    if (result.changes === 0) return res.status(404).json({ error: 'Not found' });
    res.status(204).end();
  });
  return app;
}

test('3-1 ❌ AliceがBobのメモを削除できてしまう', async () => {
  const db = setupDb();
  const app = vulnerableDeleteApp(db);
  // 閲覧は正しく拒否される
  const read = await request(app).get('/api/notes/2').set('x-test-user', '1');
  assert.strictEqual(read.status, 404);
  // 削除は通ってしまう
  const del = await request(app).delete('/api/notes/2').set('x-test-user', '1');
  assert.strictEqual(del.status, 204);
  assert.strictEqual(db.prepare('SELECT COUNT(*) AS c FROM notes WHERE id = 2').get().c, 0);
});

test('3-1 ✅ 他人のメモは削除できず、自分のメモは削除できる', async () => {
  const db = setupDb();
  const app = fixedDeleteApp(db);
  const other = await request(app).delete('/api/notes/2').set('x-test-user', '1');
  assert.strictEqual(other.status, 404);
  assert.strictEqual(db.prepare('SELECT COUNT(*) AS c FROM notes WHERE id = 2').get().c, 1);
  const own = await request(app).delete('/api/notes/1').set('x-test-user', '1');
  assert.strictEqual(own.status, 204);
});

// ===== 3-2. 管理者APIに権限チェックがない =====
function vulnerableAdminApp(db) {
  const app = express();
  // ❌ ログインさえしていれば誰でも呼べる（画面上は管理者にしかボタンを出していない）
  app.get('/api/admin/users', auth(db), (req, res) => {
    res.json(db.prepare('SELECT id, name, role FROM users').all());
  });
  return app;
}

function requireRole(role) {
  return (req, res, next) => {
    if (req.user.role !== role) return res.status(403).json({ error: 'Forbidden' });
    next();
  };
}

function fixedAdminApp(db) {
  const app = express();
  // ✅ サーバ側でロールを確認する
  app.get('/api/admin/users', auth(db), requireRole('admin'), (req, res) => {
    res.json(db.prepare('SELECT id, name, role FROM users').all());
  });
  return app;
}

test('3-2 ❌ 一般ユーザが管理者APIを呼べてしまう', async () => {
  const res = await request(vulnerableAdminApp(setupDb())).get('/api/admin/users').set('x-test-user', '1');
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.body.length, 3);
});

test('3-2 ✅ 一般ユーザは403、管理者は200', async () => {
  const app = fixedAdminApp(setupDb());
  const user = await request(app).get('/api/admin/users').set('x-test-user', '1');
  assert.strictEqual(user.status, 403);
  const admin = await request(app).get('/api/admin/users').set('x-test-user', '9');
  assert.strictEqual(admin.status, 200);
});

// ===== 3-3. 送られてきた項目をそのまま保存する（マスアサインメント） =====
function vulnerableProfileApp(db) {
  const app = express();
  app.use(express.json());
  // ❌ リクエストの項目を「全部」更新してしまう
  app.patch('/api/me', auth(db), (req, res) => {
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    const updated = { ...user, ...req.body };
    db.prepare('UPDATE users SET name = ?, role = ?, bio = ? WHERE id = ?')
      .run(updated.name, updated.role, updated.bio, req.user.id);
    res.json({ ok: true });
  });
  return app;
}

function fixedProfileApp(db) {
  const app = express();
  app.use(express.json());
  // ✅ 変更してよい項目だけを取り出す（許可リスト）
  const EDITABLE = ['name', 'bio'];
  app.patch('/api/me', auth(db), (req, res) => {
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    const changes = {};
    for (const key of EDITABLE) {
      if (typeof req.body[key] === 'string') changes[key] = req.body[key];
    }
    const updated = { ...user, ...changes };
    db.prepare('UPDATE users SET name = ?, bio = ? WHERE id = ?').run(updated.name, updated.bio, req.user.id);
    res.json({ ok: true });
  });
  return app;
}

test('3-3 ❌ プロフィール更新で role を admin に書き換えられてしまう', async () => {
  const db = setupDb();
  await request(vulnerableProfileApp(db)).patch('/api/me').set('x-test-user', '1')
    .send({ bio: 'よろしく', role: 'admin' });
  assert.strictEqual(db.prepare('SELECT role FROM users WHERE id = 1').get().role, 'admin');
});

test('3-3 ✅ role は無視され、bio だけが更新される', async () => {
  const db = setupDb();
  await request(fixedProfileApp(db)).patch('/api/me').set('x-test-user', '1')
    .send({ bio: 'よろしく', role: 'admin' });
  const row = db.prepare('SELECT role, bio FROM users WHERE id = 1').get();
  assert.strictEqual(row.role, 'user');
  assert.strictEqual(row.bio, 'よろしく');
});
