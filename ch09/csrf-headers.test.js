// 第9章：CSRF・セキュリティヘッダ
const { describe, test } = require('node:test');
const assert = require('node:assert');
const express = require('express');
const helmet = require('helmet');
const request = require('supertest');

// ===== 9-1. CSRF対策：状態を変えるリクエストの送信元を確かめる =====
const ALLOWED_ORIGINS = new Set(['https://myapp.example']);
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function checkOrigin(req, res, next) {
  if (SAFE_METHODS.has(req.method)) return next();
  const origin = req.get('origin');
  if (origin) {
    // ブラウザは別サイトからのPOSTなどに Origin ヘッダを付ける
    if (!ALLOWED_ORIGINS.has(origin)) return res.status(403).json({ error: 'Forbidden origin' });
    return next();
  }
  // Origin がない場合は、Fetch Metadata（Sec-Fetch-Site）で別サイトからの送信を拒否する
  if (req.get('sec-fetch-site') === 'cross-site') return res.status(403).json({ error: 'Forbidden' });
  next();
}

// ❌ 状態を変えるAPIに、送信元の確認がない
function unprotectedApp() {
  const app = express();
  app.use(express.json());
  app.post('/api/settings/email', (req, res) => res.json({ ok: true }));
  return app;
}

// ✅ 状態を変えるリクエストの送信元を確かめるアプリ
function csrfProtectedApp() {
  const app = express();
  app.use(express.json());
  app.use(checkOrigin);
  app.post('/api/settings/email', (req, res) => res.json({ ok: true }));
  return app;
}

describe('第9章 CSRF・CORS・セキュリティヘッダ', () => {
  describe('9-1 CSRF：利用者が知らないうちに操作させられる', () => {
    test('❌ 脆弱版：別のサイトから送られたPOSTも、そのまま受け付けてしまう', async () => {
      const res = await request(unprotectedApp()).post('/api/settings/email')
        .set('Origin', 'https://evil.example').send({});
      assert.strictEqual(res.status, 200);
    });

    test('✅ 修正版：別のサイトから送られたPOSTは拒否され（403）、自分のサイトからは通る', async () => {
      const app = csrfProtectedApp();
      // 攻撃者のサイトから送られたPOST
      const evil = await request(app).post('/api/settings/email').set('Origin', 'https://evil.example').send({});
      assert.strictEqual(evil.status, 403);
      // 自分のサイトから送られたPOST
      const own = await request(app).post('/api/settings/email').set('Origin', 'https://myapp.example').send({});
      assert.strictEqual(own.status, 200);
      // Origin がなくても、Sec-Fetch-Site で別のサイトからだとわかれば拒否する
      const crossSite = await request(app).post('/api/settings/email').set('Sec-Fetch-Site', 'cross-site').send({});
      assert.strictEqual(crossSite.status, 403);
    });
  });

  describe('9-3 セキュリティヘッダ：ブラウザに防御の方針を伝える', () => {
    test('❌ 脆弱版：何もしないExpressは、X-Powered-By を返し、主要なセキュリティヘッダを付けない', async () => {
      const app = express();
      app.get('/', (req, res) => res.send('ok'));
      const res = await request(app).get('/');
      assert.strictEqual(res.headers['x-powered-by'], 'Express'); // 使っているフレームワークがわかってしまう
      assert.strictEqual(res.headers['content-security-policy'], undefined);
      assert.strictEqual(res.headers['x-content-type-options'], undefined);
    });

    test('✅ 修正版：helmet() を入れると、主要なヘッダがまとめて設定される', async () => {
      const app = express();
      app.use(helmet());
      app.get('/', (req, res) => res.send('ok'));
      const res = await request(app).get('/');
      assert.strictEqual(res.headers['x-powered-by'], undefined);
      assert.match(res.headers['content-security-policy'], /default-src 'self'/);
      assert.match(res.headers['content-security-policy'], /frame-ancestors 'self'/);
      assert.match(res.headers['content-security-policy'], /object-src 'none'/);
      assert.strictEqual(res.headers['x-content-type-options'], 'nosniff');
      assert.strictEqual(res.headers['x-frame-options'], 'SAMEORIGIN');
      assert.match(res.headers['strict-transport-security'], /max-age=\d+/);
    });

    test('✅ 修正版：CSPは自分のアプリに合わせて調整できる（例：画像の読み込み元を追加）', async () => {
      const app = express();
      app.use(helmet({
        contentSecurityPolicy: {
          directives: {
            'img-src': ["'self'", 'data:', 'https://images.example.com'],
          },
        },
      }));
      app.get('/', (req, res) => res.send('ok'));
      const res = await request(app).get('/');
      assert.match(res.headers['content-security-policy'], /img-src 'self' data: https:\/\/images\.example\.com/);
      assert.match(res.headers['content-security-policy'], /script-src 'self'/); // ほかの既定値は残る
    });
  });
});
