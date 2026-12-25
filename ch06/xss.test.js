// 第6章：XSS（クロスサイトスクリプティング）
const { describe, test } = require('node:test');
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

// ===== 6-3. どうしてもHTMLを表示したいときはサニタイズ =====
const DOMPurify = createDOMPurify(new JSDOM('').window);

// ===== 6-4. ユーザが入力したURLをリンクにする =====
function isSafeHttpUrl(input) {
  try {
    const url = new URL(input);
    return url.protocol === 'https:' || url.protocol === 'http:';
  } catch {
    return false;
  }
}

describe('第6章 XSS', () => {
  describe('6-1 サーバでHTML文字列を組み立てる', () => {
    test('❌ 脆弱版：名前に入れた文字列が、そのままHTMLのタグとして出力されてしまう', async () => {
      const res = await request(vulnerablePageApp()).get('/hello').query({ name: PROBE });
      const dom = new JSDOM(res.text);
      assert.ok(dom.window.document.querySelector('img[onerror]')); // onerror 付きの画像タグが作られてしまう
    });

    test('✅ 修正版：エスケープすると、ただの文字として表示される', async () => {
      const res = await request(fixedPageApp()).get('/hello').query({ name: PROBE });
      const dom = new JSDOM(res.text);
      assert.strictEqual(dom.window.document.querySelector('img'), null); // タグは作られない
      assert.strictEqual(dom.window.document.querySelector('p').textContent, `こんにちは、${PROBE}さん`);
    });
  });

  describe('6-2 innerHTML や dangerouslySetInnerHTML で表示する', () => {
    test('❌ 脆弱版：innerHTML に入れた文字列が、HTMLのタグとして解釈されてしまう', () => {
      const { document } = new JSDOM('<div id="a"></div>').window;
      document.getElementById('a').innerHTML = PROBE;
      assert.ok(document.querySelector('#a img')); // 画像タグが作られてしまう
    });

    test('✅ 修正版：textContent に入れた文字列は、ただの文字として表示される', () => {
      const { document } = new JSDOM('<div id="b"></div>').window;
      document.getElementById('b').textContent = PROBE;
      assert.strictEqual(document.querySelector('#b img'), null); // タグは作られない
      assert.strictEqual(document.getElementById('b').textContent, PROBE);
    });

    test('❌ 脆弱版：Reactの dangerouslySetInnerHTML では、文字列がそのままタグとして出力されてしまう', () => {
      // JSXの <div dangerouslySetInnerHTML={{ __html: body }} /> と同じ
      const html = renderToStaticMarkup(React.createElement('div', { dangerouslySetInnerHTML: { __html: PROBE } }));
      assert.ok(new JSDOM(html).window.document.querySelector('img[onerror]')); // 画像タグが作られてしまう
    });

    test('✅ 修正版：Reactで {} を使って埋め込めば、ただの文字として出力される', () => {
      // JSXの <div style={{ whiteSpace: 'pre-wrap' }}>{body}</div> と同じ
      const html = renderToStaticMarkup(React.createElement('div', { style: { whiteSpace: 'pre-wrap' } }, PROBE));
      assert.strictEqual(new JSDOM(html).window.document.querySelector('img'), null); // タグは作られない
      assert.match(html, /white-space:pre-wrap/); // 改行はCSSで反映する
    });
  });

  describe('6-3 HTMLを表示したいときはサニタイズする', () => {
    test('✅ 修正版：DOMPurify は危険な属性やタグを取り除き、無害な装飾は残す', () => {
      const dirty = `<p><b>太字</b>と<a href="https://example.com">リンク</a></p>${PROBE}<script>alert(1)</script>`;
      const clean = DOMPurify.sanitize(dirty);
      // 危険な属性やタグは取り除かれ、太字とリンクは残る
      assert.doesNotMatch(clean, /onerror/);
      assert.doesNotMatch(clean, /<script/);
      assert.match(clean, /<b>太字<\/b>/);
      assert.match(clean, /href="https:\/\/example.com"/);
    });
  });

  describe('6-4 利用者が入力したURLをリンクにする', () => {
    test('❌ 脆弱版：エスケープしても、javascript: のリンクは防げない', () => {
      // HTMLエスケープは「タグを作らせない」対策で、URLの種類はチェックしない
      const href = escapeHtml('javascript:alert(1)');
      const { document } = new JSDOM(`<a href="${href}">link</a>`).window;
      assert.strictEqual(document.querySelector('a').protocol, 'javascript:'); // javascript: のリンクのまま
    });

    test('✅ 修正版：javascript: など、http: と https: 以外のURLは拒否する', () => {
      assert.strictEqual(isSafeHttpUrl('https://example.com/profile'), true);
      assert.strictEqual(isSafeHttpUrl('javascript:alert(1)'), false);
      assert.strictEqual(isSafeHttpUrl('  JaVaScRiPt:alert(1)'), false); // 大文字小文字・前の空白も正規化される
      assert.strictEqual(isSafeHttpUrl('data:text/html,<p>hi</p>'), false);
      assert.strictEqual(isSafeHttpUrl('/relative/path'), false); // 相対URLは別途扱う
    });
  });
});
