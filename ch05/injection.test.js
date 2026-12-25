// 第5章：インジェクション（SQL・OSコマンド・パス・SSRF）
const { describe, test } = require('node:test');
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
// テスト用のユーザ（x-test-user ヘッダに入れる値）。メモ1「買い物リスト」は Alice、メモ2は Bob のもの
const ALICE = '1';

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

// ===== 5-2. 並び順（ORDER BY）は許可リストで =====
// ❌ 並び順を、送られてきた値のままSQL文につなげる
function vulnerableSortApp(db) {
  const app = express();
  app.get('/api/notes', login, (req, res) => {
    const sql = `SELECT id, body FROM notes WHERE user_id = ? ORDER BY ${req.query.sort}`;
    res.json(db.prepare(sql).all(req.user.id));
  });
  // SQLのエラーは500として返す（テストの出力にエラーの詳細を出さないため）
  app.use((err, req, res, next) => res.status(500).json({ error: 'Internal Server Error' }));
  return app;
}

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

// 2行だけのテキストファイルを作り、そのパスを返す
function makeTextFile() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ch05-'));
  const file = path.join(dir, 'a.txt');
  fs.writeFileSync(file, 'one\ntwo\n');
  return file;
}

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

// ❌ よくある不十分な修正：文字列の先頭だけで確かめる
function isAllowedUrlByPrefix(input) {
  return String(input).startsWith('https://api.example.com');
}

describe('第5章 インジェクション', () => {
  describe('5-1 SQLインジェクション', () => {
    test('❌ 脆弱版：記号を含む検索語で、他人のメモまで返ってしまう', async () => {
      // Alice として検索しているのに……
      const res = await request(vulnerableSearchApp(setupDb()))
        .get('/api/notes/search').query({ q: PROBE }).set('x-test-user', ALICE);
      assert.ok(res.body.some((n) => n.body === 'Bobの秘密のメモ')); // Bobのメモまで返ってくる
    });

    test('✅ 修正版：プレースホルダなら、記号はただの文字として扱われる', async () => {
      const app = fixedSearchApp(setupDb());
      // 記号を含む検索語は、ただの文字として検索されるので、何も見つからない
      const probe = await request(app).get('/api/notes/search').query({ q: PROBE }).set('x-test-user', ALICE);
      assert.deepStrictEqual(probe.body, []);
      // 普通の検索語なら、自分のメモが見つかる
      const normal = await request(app).get('/api/notes/search').query({ q: '買い物' }).set('x-test-user', ALICE);
      assert.strictEqual(normal.body.length, 1);
    });
  });

  describe('5-2 並び替え（ORDER BY）の落とし穴', () => {
    test('❌ 脆弱版：sort の値がそのままSQL文に入り、想定外の値でエラーになってしまう（500）', async () => {
      const app = vulnerableSortApp(setupDb());
      // 「; DROP TABLE notes」までがSQL文の一部として解釈され、SQLのエラーになる
      const res = await request(app).get('/api/notes')
        .query({ sort: 'body; DROP TABLE notes' }).set('x-test-user', ALICE);
      assert.strictEqual(res.status, 500);
    });

    test('✅ 修正版：想定外の sort の値は既定の並び順になり、SQL文には入らない', async () => {
      const app = fixedSortApp(setupDb());
      const res = await request(app).get('/api/notes')
        .query({ sort: 'body; DROP TABLE notes' }).set('x-test-user', ALICE);
      // エラーにならず、自分のメモ（1件）が既定の並び順で返る
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.length, 1);
    });
  });

  describe('5-3 OSコマンドインジェクション', () => {
    test('❌ 脆弱版：ファイル名に ; を含めると、別のコマンドまで実行されてしまう', async () => {
      const file = makeTextFile();
      const out = await countLinesVulnerable(`${file}; echo INJECTED`);
      assert.match(out, /INJECTED/); // echo コマンドまで実行されてしまう
    });

    test('✅ 修正版：引数を配列で渡すと、; はファイル名の一部として扱われる', async () => {
      const file = makeTextFile();
      // 「; echo INJECTED」までがファイル名とみなされ、そのファイルはないのでエラーになる
      await assert.rejects(countLinesSafer(`${file}; echo INJECTED`), (err) => {
        assert.doesNotMatch(String(err.stdout), /INJECTED/); // echo は実行されていない
        return true;
      });
      // 普通のファイル名なら、行数を数えられる（wc -l の出力は「2 ファイル名」）
      assert.match(await countLinesSafer(file), /^\s*2 /);
      assert.strictEqual(countLinesBest(file), 2);
    });
  });

  describe('5-4 パストラバーサル', () => {
    test('❌ 脆弱版：../ を含む名前で、フォルダの外のファイルが読めてしまう', async () => {
      const { uploads } = makeDirs();
      const res = await request(vulnerableDownloadApp(uploads)).get('/download').query({ name: '../secret.env' });
      assert.match(res.text, /DB_PASSWORD/); // フォルダの外にある secret.env の中身が返ってくる
    });

    test('✅ 修正版：フォルダの外を指す名前は拒否され（400）、中のファイルは読める', async () => {
      const { uploads } = makeDirs();
      const app = fixedDownloadApp(uploads);
      const outside = await request(app).get('/download').query({ name: '../secret.env' });
      assert.strictEqual(outside.status, 400);
      const inside = await request(app).get('/download').query({ name: 'report.txt' });
      assert.strictEqual(inside.text, '公開してよいファイル');
    });
  });

  describe('5-5 SSRF：サーバに任意のURLを取りに行かせる', () => {
    test('❌ 脆弱版：先頭一致だけで確かめると、別のホストに向かうURLが通ってしまう', () => {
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

    test('✅ 修正版：許可リストにある https のURLだけを通す', () => {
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
  });
});
