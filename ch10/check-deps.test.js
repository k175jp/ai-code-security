// 第10章：依存パッケージの確認スクリプトのテスト（npmレジストリに接続します）
const { describe, test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { checkPackageJson } = require('./check-deps');

describe('第10章 依存パッケージ', () => {
  describe('10-3 インストール前に確かめる', () => {
    test('✅ 確認スクリプト：定番パッケージはOK、開発終了は「要確認」、存在しない名前は「危険」', () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ch10-'));
      const file = path.join(dir, 'package.json');
      fs.writeFileSync(file, JSON.stringify({
        dependencies: {
          express: '^5.0.0',
          // 古い情報をもとにAIが提案しがちな、開発が終了したパッケージの例
          csurf: '^1.11.0',
          // AIが作り出しがちな「それっぽいけれど存在しない」名前の例
          'express-secure-auth-helper-zz9-book-sample': '^1.0.0',
        },
      }));
      const results = checkPackageJson(file);
      const byName = Object.fromEntries(results.map((r) => [r.name, r]));
      assert.strictEqual(byName.express.level, 'OK');
      assert.strictEqual(byName.csurf.level, '要確認');
      assert.match(byName.csurf.reason, /deprecated/);
      assert.strictEqual(byName['express-secure-auth-helper-zz9-book-sample'].level, '危険');
    });
  });
});
