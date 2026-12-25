#!/usr/bin/env node
// 第10章：package.json の依存パッケージが「実在するか」「開発が終了していないか」「最近作られたばかりではないか」をざっと確かめる
// 使い方: node check-deps.js path/to/package.json
// npm レジストリへの問い合わせに `npm view` を使います（ネットワーク接続が必要です）。
const fs = require('node:fs');
const { execFileSync } = require('node:child_process');

const NEW_PACKAGE_DAYS = 90;

function lookup(name) {
  try {
    const out = execFileSync('npm', ['view', name, 'name', 'time.created', 'repository.url', 'deprecated', '--json'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return JSON.parse(out);
  } catch (err) {
    if (/E404|404 Not Found/.test(String(err.stderr))) return null;
    throw err;
  }
}

function checkPackageJson(file, { now = Date.now() } = {}) {
  const pkg = JSON.parse(fs.readFileSync(file, 'utf8'));
  const names = Object.keys({ ...pkg.dependencies, ...pkg.devDependencies });
  const results = [];
  for (const name of names) {
    const info = lookup(name);
    if (!info) {
      results.push({ name, level: '危険', reason: 'npmに存在しません（AIが名前を作り出した可能性）' });
      continue;
    }
    if (info.deprecated) {
      results.push({ name, level: '要確認', reason: `開発終了（deprecated）: ${info.deprecated}` });
      continue;
    }
    const created = new Date(info['time.created']);
    const ageDays = Math.floor((now - created.getTime()) / 86400000);
    if (ageDays < NEW_PACKAGE_DAYS) {
      results.push({ name, level: '要確認', reason: `公開から${ageDays}日しか経っていません` });
    } else if (!info['repository.url']) {
      results.push({ name, level: '要確認', reason: 'ソースコードのリポジトリが登録されていません' });
    } else {
      results.push({ name, level: 'OK', reason: `公開から${ageDays}日` });
    }
  }
  return results;
}

module.exports = { checkPackageJson };

if (require.main === module) {
  const file = process.argv[2] || 'package.json';
  const results = checkPackageJson(file);
  for (const r of results) console.log(`[${r.level}] ${r.name}: ${r.reason}`);
  if (results.some((r) => r.level !== 'OK')) process.exitCode = 1;
}
