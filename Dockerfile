# 「脆弱性診断士が教える AIが書いたWebアプリの守り方」検証用コードの実行環境
FROM node:24-bookworm-slim

WORKDIR /app

# 依存パッケージを先に入れておく（package*.json が変わらない限り再利用される）
# インストール時のスクリプトは実行しない（.npmrc の ignore-scripts=true と同じ設定）
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts

COPY . .

CMD ["npm", "test"]
