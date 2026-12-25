// 第2章：自分のアプリ用テストのテンプレート
// 「2人のユーザで同じ操作をして、他人のデータに触れないこと」を確かめる基本形
const { describe, test } = require('node:test');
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

// テスト用のユーザ（x-test-user ヘッダに入れる値）。メモ1は Alice、メモ2は Bob のもの
const ALICE = '1';
const BOB = '2';

describe('第2章 準備', () => {
  describe('2人のユーザで試すテストのテンプレート', () => {
    test('✅ テンプレート：ログインしていないと、メモを読めない（401）', async () => {
      const res = await request(createApp()).get('/api/notes/1');
      assert.strictEqual(res.status, 401);
    });

    test('✅ テンプレート：Aliceは自分のメモを読める', async () => {
      const res = await request(createApp()).get('/api/notes/1').set('x-test-user', ALICE);
      assert.strictEqual(res.status, 200);
    });

    test('✅ テンプレート：AliceはBobのメモを読めない（404）', async () => {
      const res = await request(createApp()).get('/api/notes/2').set('x-test-user', ALICE);
      assert.strictEqual(res.status, 404);
    });

    test('✅ テンプレート：BobはAliceのメモを読めない（404）', async () => {
      const res = await request(createApp()).get('/api/notes/1').set('x-test-user', BOB);
      assert.strictEqual(res.status, 404);
    });
  });
});
