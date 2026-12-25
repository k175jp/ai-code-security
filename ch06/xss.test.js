// 第6章：XSS（クロスサイトスクリプティング）
const { test } = require('node:test');
const assert = require('node:assert');
const express = require('express');
const request = require('supertest');
const { JSDOM } = require('jsdom');
const createDOMPurify = require('dompurify');
const React = require('react');
const { renderToStaticMarkup } = require('react-dom/server');

// 確認用の入力：これが「タグとして解釈されるか」「文字として表示されるか」を見る
const PROBE = '<img src=x onerror=alert(1)>';

// ===== 6-1. サーバでHTML文字列を組み立てる =====
function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function vulnerablePageApp() {
  const app = express();
  // ❌ 入力をそのままHTMLに埋め込む
  app.get('/hello', (req, res) => res.send(`<p>こんにちは、${req.query.name}さん</p>`));
  return app;
}
function fixedPageApp() {
  const app = express();
  // ✅ HTMLに入れる前にエスケープする
  app.get('/hello', (req, res) => res.send(`<p>こんにちは、${escapeHtml(req.query.name ?? '')}さん</p>`));
  return app;
}

test('6-1 ❌ 入力がタグとして出力される', async () => {
  const res = await request(vulnerablePageApp()).get('/hello').query({ name: PROBE });
  const dom = new JSDOM(res.text);
  assert.ok(dom.window.document.querySelector('img[onerror]'));
});

test('6-1 ✅ エスケープすると、ただの文字として表示される', async () => {
  const res = await request(fixedPageApp()).get('/hello').query({ name: PROBE });
  const dom = new JSDOM(res.text);
  assert.strictEqual(dom.window.document.querySelector('img'), null);
  assert.match(dom.window.document.querySelector('p').textContent, /<img src=x onerror=alert\(1\)>/);
});

// ===== 6-2. ブラウザ側：innerHTML と textContent =====
test('6-2 ❌ innerHTML は要素を作り、✅ textContent は文字のまま', () => {
  const { document } = new JSDOM('<div id="a"></div><div id="b"></div>').window;
  document.getElementById('a').innerHTML = PROBE; // ❌
  document.getElementById('b').textContent = PROBE; // ✅
  assert.ok(document.querySelector('#a img'));
  assert.strictEqual(document.querySelector('#b img'), null);
  assert.strictEqual(document.getElementById('b').textContent, PROBE);
});

test('6-2 ❌ Reactの dangerouslySetInnerHTML はタグを作り、✅ {} で埋め込めば文字のまま', () => {
  // JSXの <div dangerouslySetInnerHTML={{ __html: body }} /> と同じ
  const bad = renderToStaticMarkup(React.createElement('div', { dangerouslySetInnerHTML: { __html: PROBE } }));
  // JSXの <div style={{ whiteSpace: 'pre-wrap' }}>{body}</div> と同じ
  const good = renderToStaticMarkup(React.createElement('div', { style: { whiteSpace: 'pre-wrap' } }, PROBE));
  assert.ok(new JSDOM(bad).window.document.querySelector('img[onerror]'));
  assert.strictEqual(new JSDOM(good).window.document.querySelector('img'), null);
  assert.match(good, /white-space:pre-wrap/);
});

// ===== 6-3. どうしてもHTMLを表示したいときはサニタイズ =====
const DOMPurify = createDOMPurify(new JSDOM('').window);

test('6-3 ✅ DOMPurify は危険な属性やタグを取り除き、無害な装飾は残す', () => {
  const dirty = `<p><b>太字</b>と<a href="https://example.com">リンク</a></p>${PROBE}<script>alert(1)</script>`;
  const clean = DOMPurify.sanitize(dirty);
  assert.doesNotMatch(clean, /onerror/);
  assert.doesNotMatch(clean, /<script/);
  assert.match(clean, /<b>太字<\/b>/);
  assert.match(clean, /href="https:\/\/example.com"/);
});

// ===== 6-4. ユーザが入力したURLをリンクにする =====
function isSafeHttpUrl(input) {
  try {
    const url = new URL(input);
    return url.protocol === 'https:' || url.protocol === 'http:';
  } catch {
    return false;
  }
}

test('6-4 ✅ javascript: など http(s) 以外のURLは拒否する', () => {
  assert.strictEqual(isSafeHttpUrl('https://example.com/profile'), true);
  assert.strictEqual(isSafeHttpUrl('javascript:alert(1)'), false);
  assert.strictEqual(isSafeHttpUrl('  JaVaScRiPt:alert(1)'), false); // 大文字小文字・前の空白も正規化される
  assert.strictEqual(isSafeHttpUrl('data:text/html,<p>hi</p>'), false);
  assert.strictEqual(isSafeHttpUrl('/relative/path'), false); // 相対URLは別途扱う
});

test('6-4 補足：エスケープしても javascript: のリンクは防げない', () => {
  // HTMLエスケープは「タグを作らせない」対策で、URLの種類はチェックしない
  const href = escapeHtml('javascript:alert(1)');
  const { document } = new JSDOM(`<a href="${href}">link</a>`).window;
  assert.strictEqual(document.querySelector('a').protocol, 'javascript:');
});
