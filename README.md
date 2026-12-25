# 検証用コード

Zennの本「脆弱性診断士が教える AIが書いたWebアプリの守り方」に載せているコードと、その動作を確かめるテスト（58件）です。

## Dockerで実行する

Dockerが入っていて `docker compose` コマンドが使える状態なら、Node.js のインストールは不要です。

```bash
docker compose run --rm test                               # 全58件
docker compose run --rm test node --test "ch03/*.test.js"  # 第3章だけ
```

- 初回はイメージの作成に数分かかります。
- このフォルダの中身がそのままコンテナに反映されるので、テストを書き換えても作り直しは不要です。
- `package.json` を変えたときは、次のコマンドで作り直してください。

```bash
docker compose down -v
docker compose build
```

## Node.js で直接実行する

Node.js 24 以降の LTS 版をおすすめします（Node.js 22.23.5 と 24.19.0 で動作を確認しています。Node.js 22 のサポートは2027年4月30日で終了します）。

```bash
npm install
npm test
```

## インストール時のスクリプトについて

`.npmrc` に `ignore-scripts=true` を設定し、`npm install` のときにパッケージのスクリプトを実行しないようにしています（本の第10章で紹介している対策です）。better-sqlite3 は Windows・Mac・Linux 向けのビルド済みファイルを同梱しているため、この設定のままで動きます。Python や C++ のビルドツールは不要です。

## 注意

- 第10章のテストは npm レジストリに接続します（ネットワークが必要です）。
- ここにあるコードは、すべて自分のPCの中だけで完結するテストです。他人が運営するサイトやサービスに対して試さないでください。

## フォルダ構成

| フォルダ | 章 | 内容 |
| --- | --- | --- |
| ch01 | 第1章 | 認可の欠落・CORSの例 |
| ch02 | 第2章 | 2人のユーザで試すテストのテンプレート |
| ch03 | 第3章 | アクセス制御の不備 |
| ch04 | 第4章 | 認証・セッション |
| ch05 | 第5章 | インジェクション・SSRF |
| ch06 | 第6章 | XSS（React の例を含む） |
| ch07 | 第7章 | 秘密情報の漏えい（`check-secrets.js` を含む） |
| ch08 | 第8章 | SupabaseのRLS（PGliteで再現） |
| ch09 | 第9章 | CSRF・セキュリティヘッダ |
| ch10 | 第10章 | 依存パッケージ（`check-deps.js` を含む） |
