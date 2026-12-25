// 第2章：自分のアプリ用テストのテンプレート
// 「2人のユーザで同じ操作をして、他人のデータに触れないこと」を確かめる基本形
const { test } = require('node:test');
const assert = require('node:assert');
const express = require('express');
const request = require('supertest');

// --- テスト対象のアプリ（本来は自分のアプリを require する） ---
function createApp() {
  const notes = [
    { id: 1, userId: 1, body: 'Aliceのメモ' },
    { id: 2, userId: 2, body: 'Bobのメモ' },
  ];
  const app = express();
  // テスト用のログイン代わり：x-test-user ヘッダの値を「ログイン中のユーザID」とみなす
  app.use((req, res, next) => {
    const id = Number(req.get('x-test-user'));
    if (id) req.user = { id };
    next();
  });
  app.get('/api/notes/:id', (req, res) => {
    if (!req.user) return res.status(401).json({ error: 'Unauthorized' });
    const note = notes.find((n) => n.id === Number(req.params.id) && n.userId === req.user.id);
    if (!note) return res.status(404).json({ error: 'Not found' });
    res.json(note);
  });
  return app;
}

const ALICE = '1';
const BOB = '2';

test('未ログインは401', async () => {
  const res = await request(createApp()).get('/api/notes/1');
  assert.strictEqual(res.status, 401);
});

test('Aliceは自分のメモを読める', async () => {
  const res = await request(createApp()).get('/api/notes/1').set('x-test-user', ALICE);
  assert.strictEqual(res.status, 200);
});

test('AliceはBobのメモを読めない', async () => {
  const res = await request(createApp()).get('/api/notes/2').set('x-test-user', ALICE);
  assert.strictEqual(res.status, 404);
});

test('BobはAliceのメモを読めない', async () => {
  const res = await request(createApp()).get('/api/notes/1').set('x-test-user', BOB);
  assert.strictEqual(res.status, 404);
});
