#!/usr/bin/env node
// 第7章：公開するフォルダ（ビルド結果など）に、秘密情報らしき文字列が紛れ込んでいないかを調べる簡易スクリプト
// 使い方: node check-secrets.js dist
// ※ 代表的なパターンだけを見る簡易版です。gitleaks や GitHub の Secret scanning との併用をおすすめします。
const fs = require('node:fs');
const path = require('node:path');

const RULES = [
  { rule: 'OpenAI APIキー', pattern: /sk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{32,}/ },
  { rule: 'Anthropic APIキー', pattern: /sk-ant-[A-Za-z0-9_-]{32,}/ },
  { rule: 'AWSアクセスキーID', pattern: /\bAKIA[0-9A-Z]{16}\b/ },
  { rule: 'Stripeシークレットキー', pattern: /\bsk_live_[A-Za-z0-9]{20,}/ },
  { rule: 'GitHubトークン', pattern: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/ },
  { rule: 'Supabaseシークレットキー', pattern: /\bsb_secret_[A-Za-z0-9_-]{20,}/ },
  { rule: '秘密鍵', pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { rule: 'service_role という文字列', pattern: /service_role/i },
];

const SKIP_DIRS = new Set(['node_modules', '.git']);
const TEXT_EXT = new Set(['.js', '.mjs', '.cjs', '.map', '.html', '.css', '.json', '.txt', '.env', '.ts', '.tsx', '.jsx']);

function walk(dir, files = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, files);
    else if (TEXT_EXT.has(path.extname(entry.name)) || entry.name.startsWith('.env')) files.push(full);
  }
  return files;
}

function scanDirectory(dir) {
  const findings = [];
  for (const file of walk(dir)) {
    const text = fs.readFileSync(file, 'utf8');
    for (const { rule, pattern } of RULES) {
      const m = text.match(pattern);
      if (m) findings.push({ file, rule, preview: m[0].slice(0, 12) + '…' });
    }
  }
  return findings;
}

module.exports = { scanDirectory };

if (require.main === module) {
  const target = process.argv[2] || 'dist';
  const findings = scanDirectory(target);
  if (findings.length === 0) {
    console.log(`OK: ${target} から秘密情報らしき文字列は見つかりませんでした`);
  } else {
    for (const f of findings) console.log(`要確認: ${f.rule} → ${f.file} (${f.preview})`);
    process.exitCode = 1;
  }
}
