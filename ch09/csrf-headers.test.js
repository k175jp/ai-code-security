// 第9章：CSRF・セキュリティヘッダ
const { test } = require('node:test');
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

function app91() {
  const app = express();
  app.use(express.json());
  app.use(checkOrigin);
  app.post('/api/settings/email', (req, res) => res.json({ ok: true }));
  return app;
}

test('9-1 ✅ 別サイトからのPOSTは403、自分のサイトからは200', async () => {
  const app = app91();
  const evil = await request(app).post('/api/settings/email').set('Origin', 'https://evil.example').send({});
  assert.strictEqual(evil.status, 403);
  const own = await request(app).post('/api/settings/email').set('Origin', 'https://myapp.example').send({});
  assert.strictEqual(own.status, 200);
  const crossSite = await request(app).post('/api/settings/email').set('Sec-Fetch-Site', 'cross-site').send({});
  assert.strictEqual(crossSite.status, 403);
});

// ===== 9-2. セキュリティヘッダ =====
test('9-2 ❌ 何もしないExpressは X-Powered-By を返し、主要なセキュリティヘッダがない', async () => {
  const app = express();
  app.get('/', (req, res) => res.send('ok'));
  const res = await request(app).get('/');
  assert.strictEqual(res.headers['x-powered-by'], 'Express');
  assert.strictEqual(res.headers['content-security-policy'], undefined);
  assert.strictEqual(res.headers['x-content-type-options'], undefined);
});

test('9-2 ✅ helmet() を入れると、主要なヘッダがまとめて設定される', async () => {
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

test('9-2 ✅ CSPは自分のアプリに合わせて調整できる（例：画像の取得元を追加）', async () => {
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
