// 第5章：インジェクション（SQL・OSコマンド・パス・SSRF）
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { exec, execFile } = require('node:child_process');
const { promisify } = require('node:util');
const express = require('express');
const Database = require('better-sqlite3');
const request = require('supertest');

function setupDb() {
  const db = new Database(':memory:');
  db.exec(`
    CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER, body TEXT, created_at TEXT);
    INSERT INTO notes VALUES (1, 1, '買い物リスト', '2026-12-01'), (2, 2, 'Bobの秘密のメモ', '2026-12-02');
  `);
  return db;
}
function login(req, res, next) {
  req.user = { id: Number(req.get('x-test-user')) };
  if (!req.user.id) return res.status(401).end();
  next();
}

// ===== 5-1. SQLインジェクション =====
function vulnerableSearchApp(db) {
  const app = express();
  app.get('/api/notes/search', login, (req, res) => {
    // ❌ 入力をSQL文に直接埋め込む
    const sql = `SELECT id, body FROM notes WHERE user_id = ${req.user.id} AND body LIKE '%${req.query.q}%'`;
    res.json(db.prepare(sql).all());
  });
  return app;
}

function fixedSearchApp(db) {
  const app = express();
  app.get('/api/notes/search', login, (req, res) => {
    // ✅ プレースホルダ（?）で値を渡す
    const q = String(req.query.q ?? '');
    const rows = db
      .prepare("SELECT id, body FROM notes WHERE user_id = ? AND body LIKE ? ESCAPE '\\'")
      .all(req.user.id, `%${q.replace(/[\\%_]/g, '\\$&')}%`);
    res.json(rows);
  });
  return app;
}

// 検索語に記号を入れたときにSQL文の意味が変わるかを確かめる、最小限の確認用文字列
const PROBE = "%' OR 1=1 --";

test('5-1 ❌ 記号を含む検索語で、他人のメモまで返ってしまう', async () => {
  const res = await request(vulnerableSearchApp(setupDb()))
    .get('/api/notes/search').query({ q: PROBE }).set('x-test-user', '1');
  assert.ok(res.body.some((n) => n.body === 'Bobの秘密のメモ'));
});

test('5-1 ✅ プレースホルダなら、記号は単なる文字として扱われる', async () => {
  const app = fixedSearchApp(setupDb());
  const probe = await request(app).get('/api/notes/search').query({ q: PROBE }).set('x-test-user', '1');
  assert.deepStrictEqual(probe.body, []);
  const normal = await request(app).get('/api/notes/search').query({ q: '買い物' }).set('x-test-user', '1');
  assert.strictEqual(normal.body.length, 1);
});

// ===== 5-2. 並び順（ORDER BY）は許可リストで =====
const SORT_COLUMNS = { newest: 'created_at DESC', oldest: 'created_at ASC' };
function fixedSortApp(db) {
  const app = express();
  app.get('/api/notes', login, (req, res) => {
    // ✅ 列名はプレースホルダにできないので、決められた選択肢から選ぶ
    const order = SORT_COLUMNS[req.query.sort] ?? SORT_COLUMNS.newest;
    res.json(db.prepare(`SELECT id, body FROM notes WHERE user_id = ? ORDER BY ${order}`).all(req.user.id));
  });
  return app;
}

test('5-2 ✅ 想定外の sort 値は既定の並び順になり、SQL文には入らない', async () => {
  const app = fixedSortApp(setupDb());
  const res = await request(app).get('/api/notes').query({ sort: 'body; DROP TABLE notes' }).set('x-test-user', '1');
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.body.length, 1);
});

// ===== 5-3. OSコマンドインジェクション =====
const execAsync = promisify(exec);
const execFileAsync = promisify(execFile);

// ❌ シェル経由で、入力を文字列としてつなげる
async function countLinesVulnerable(filename) {
  const { stdout } = await execAsync(`wc -l ${filename}`);
  return stdout;
}
// ✅（次善）シェルを通さず、引数を配列で渡す
async function countLinesSafer(filename) {
  const { stdout } = await execFileAsync('wc', ['-l', '--', filename]);
  return stdout;
}
// ✅（最善）そもそも外部コマンドを使わない
function countLinesBest(filePath) {
  const text = fs.readFileSync(filePath, 'utf8');
  return text.split('\n').length - (text.endsWith('\n') ? 1 : 0);
}

test('5-3 ❌ ファイル名に ; を含めると、別のコマンドまで実行されてしまう', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ch05-'));
  fs.writeFileSync(path.join(dir, 'a.txt'), 'one\ntwo\n');
  const out = await countLinesVulnerable(`${path.join(dir, 'a.txt')}; echo INJECTED`);
  assert.match(out, /INJECTED/);
});

test('5-3 ✅ 引数を配列で渡すと、; はファイル名の一部として扱われる', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ch05-'));
  fs.writeFileSync(path.join(dir, 'a.txt'), 'one\ntwo\n');
  await assert.rejects(countLinesSafer(`${path.join(dir, 'a.txt')}; echo INJECTED`), (err) => {
    assert.doesNotMatch(String(err.stdout), /INJECTED/);
    return true;
  });
  assert.match(await countLinesSafer(path.join(dir, 'a.txt')), /^\s*2 /);
  assert.strictEqual(countLinesBest(path.join(dir, 'a.txt')), 2);
});

// ===== 5-4. パストラバーサル =====
function makeDirs() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ch05-files-'));
  const uploads = path.join(root, 'uploads');
  fs.mkdirSync(uploads);
  fs.writeFileSync(path.join(uploads, 'report.txt'), '公開してよいファイル');
  fs.writeFileSync(path.join(root, 'secret.env'), 'DB_PASSWORD=should-not-leak');
  return { uploads };
}

function vulnerableDownloadApp(uploads) {
  const app = express();
  app.get('/download', (req, res) => {
    // ❌ 入力をそのままパスにつなげる
    const filePath = path.join(uploads, String(req.query.name));
    fs.readFile(filePath, 'utf8', (err, data) => (err ? res.status(404).end() : res.send(data)));
  });
  return app;
}

function fixedDownloadApp(uploads) {
  const app = express();
  const base = path.resolve(uploads);
  app.get('/download', (req, res) => {
    // ✅ 解決後のパスが、許可したフォルダの中にあるかを確認する
    const filePath = path.resolve(base, String(req.query.name));
    if (!filePath.startsWith(base + path.sep)) return res.status(400).json({ error: 'Bad request' });
    fs.readFile(filePath, 'utf8', (err, data) => (err ? res.status(404).end() : res.send(data)));
  });
  return app;
}

test('5-4 ❌ ../ を含む名前で、フォルダの外のファイルが読めてしまう', async () => {
  const { uploads } = makeDirs();
  const res = await request(vulnerableDownloadApp(uploads)).get('/download').query({ name: '../secret.env' });
  assert.match(res.text, /DB_PASSWORD/);
});

test('5-4 ✅ フォルダの外を指す名前は400、中のファイルは読める', async () => {
  const { uploads } = makeDirs();
  const app = fixedDownloadApp(uploads);
  assert.strictEqual((await request(app).get('/download').query({ name: '../secret.env' })).status, 400);
  const ok = await request(app).get('/download').query({ name: 'report.txt' });
  assert.strictEqual(ok.text, '公開してよいファイル');
});

// ===== 5-5. SSRF：サーバに任意のURLを取りに行かせない =====
const ALLOWED_HOSTS = new Set(['api.example.com', 'images.example.com']);
function isAllowedUrl(input) {
  let url;
  try {
    url = new URL(input);
  } catch {
    return false;
  }
  return url.protocol === 'https:' && ALLOWED_HOSTS.has(url.hostname) && url.port === '' && !url.username && !url.password;
}

test('5-5 ✅ 許可リストにある https のURLだけを通す', () => {
  assert.strictEqual(isAllowedUrl('https://api.example.com/v1/items'), true);
  assert.strictEqual(isAllowedUrl('http://api.example.com/'), false); // httpは不可
  assert.strictEqual(isAllowedUrl('https://169.254.169.254/latest/meta-data/'), false); // クラウドのメタデータ
  assert.strictEqual(isAllowedUrl('https://localhost/admin'), false);
  assert.strictEqual(isAllowedUrl('https://api.example.com.attacker.test/'), false); // 似た名前
  assert.strictEqual(isAllowedUrl('https://api.example.com@attacker.test/'), false); // @ の前はユーザ名扱い
  assert.strictEqual(isAllowedUrl('https://api.example.com:@attacker.test/'), false); // : のあとは空のパスワード扱い
  assert.strictEqual(isAllowedUrl('https://api.example.com:8443/'), false); // ポート指定
  assert.strictEqual(isAllowedUrl('file:///etc/passwd'), false);
  assert.strictEqual(isAllowedUrl('not a url'), false);
});

// ❌ よくある不十分な修正：文字列の先頭だけで確かめる
function isAllowedUrlByPrefix(input) {
  return String(input).startsWith('https://api.example.com');
}

test('5-5 ❌ 先頭一致だけだと、別のホストに向かうURLが通ってしまう', () => {
  for (const url of [
    'https://api.example.com.attacker.test/', // 似た名前の別ホスト
    'https://api.example.com@attacker.test/', // @ より前はユーザ名
    'https://api.example.com:@attacker.test/', // : のあとは空のパスワード
  ]) {
    assert.strictEqual(isAllowedUrlByPrefix(url), true); // チェックは通るのに……
    assert.notStrictEqual(new URL(url).hostname, 'api.example.com'); // 実際の接続先は別のホスト
    assert.strictEqual(isAllowedUrl(url), false); // ✅ new URL() で分解して比べれば拒否できる
  }
});
