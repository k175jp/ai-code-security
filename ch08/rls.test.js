// 第8章：BaaS（Supabase）の設定ミス ― 行レベルセキュリティ（RLS）の検証
// 本物のPostgres（PGlite）上に、Supabaseの anon / authenticated ロールと auth.uid() を簡易的に再現して確かめる。
// ※ auth.uid() はSupabaseの実装を模した簡易版です（JWTの sub を設定値から読む）。
const { test } = require('node:test');
const assert = require('node:assert');
const { PGlite } = require('@electric-sql/pglite');

const ALICE = '11111111-1111-1111-1111-111111111111';
const BOB = '22222222-2222-2222-2222-222222222222';

async function setup() {
  const db = new PGlite();
  await db.exec(`
    -- Supabaseの環境を簡易再現
    CREATE ROLE anon NOLOGIN;
    CREATE ROLE authenticated NOLOGIN;
    CREATE SCHEMA auth;
    CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS $$
      SELECT nullif(current_setting('request.jwt.claim.sub', true), '')::uuid
    $$;
    GRANT USAGE ON SCHEMA auth TO anon, authenticated;
    GRANT EXECUTE ON FUNCTION auth.uid() TO anon, authenticated;

    -- AIが作りがちなテーブル（RLSなし）
    CREATE TABLE public.notes (
      id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      user_id uuid NOT NULL,
      body text NOT NULL
    );
    -- 公開スキーマのテーブルに anon / authenticated から操作できる権限が付いている状態
    GRANT SELECT, INSERT, UPDATE, DELETE ON public.notes TO anon, authenticated;

    INSERT INTO public.notes (user_id, body) VALUES
      ('${ALICE}', 'Aliceのメモ'),
      ('${BOB}', 'Bobのメモ');
  `);
  return db;
}

// 指定したロール・ユーザとしてSQLを実行する（Supabaseがリクエストごとにやっていることの簡易版）
async function as(db, role, userId, sql, params = []) {
  return db.transaction(async (tx) => {
    await tx.query(`SELECT set_config('request.jwt.claim.sub', $1, true)`, [userId ?? '']);
    await tx.exec(`SET LOCAL ROLE ${role}`);
    return tx.query(sql, params);
  });
}

// ✅ 正しい設定：RLSを有効にし、自分の行だけを操作できるポリシーを作る
const SECURE_POLICIES = `
  ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;

  CREATE POLICY "自分のメモを読める" ON public.notes
    FOR SELECT TO authenticated
    USING ( (SELECT auth.uid()) = user_id );

  CREATE POLICY "自分のメモを作れる" ON public.notes
    FOR INSERT TO authenticated
    WITH CHECK ( (SELECT auth.uid()) = user_id );

  CREATE POLICY "自分のメモを更新できる" ON public.notes
    FOR UPDATE TO authenticated
    USING ( (SELECT auth.uid()) = user_id )
    WITH CHECK ( (SELECT auth.uid()) = user_id );

  CREATE POLICY "自分のメモを削除できる" ON public.notes
    FOR DELETE TO authenticated
    USING ( (SELECT auth.uid()) = user_id );
`;

test('8-1 ❌ RLSが無効だと、未ログイン（anon）でも全員のメモが読める', async () => {
  const db = await setup();
  const res = await as(db, 'anon', null, 'SELECT body FROM public.notes ORDER BY id');
  assert.deepStrictEqual(res.rows.map((r) => r.body), ['Aliceのメモ', 'Bobのメモ']);
});

test('8-1 ❌ RLSが無効だと、AliceがBobのメモを書き換えられる', async () => {
  const db = await setup();
  const res = await as(db, 'authenticated', ALICE, `UPDATE public.notes SET body = '書き換え' WHERE user_id = $1`, [BOB]);
  assert.strictEqual(res.affectedRows, 1);
});

test('8-2 ❌ エラーを消すための「誰でもOK」ポリシーは、RLSなしと同じ', async () => {
  const db = await setup();
  await db.exec(`
    ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
    CREATE POLICY "allow all" ON public.notes FOR ALL USING (true) WITH CHECK (true);
  `);
  const res = await as(db, 'anon', null, 'SELECT body FROM public.notes');
  assert.strictEqual(res.rows.length, 2);
});

test('8-3 ✅ RLS＋所有者ポリシー：未ログインは0件、Aliceは自分の分だけ', async () => {
  const db = await setup();
  await db.exec(SECURE_POLICIES);
  const anon = await as(db, 'anon', null, 'SELECT body FROM public.notes');
  assert.strictEqual(anon.rows.length, 0);
  const alice = await as(db, 'authenticated', ALICE, 'SELECT body FROM public.notes');
  assert.deepStrictEqual(alice.rows.map((r) => r.body), ['Aliceのメモ']);
});

test('8-3 ✅ Bobのメモの更新・削除は0件になる', async () => {
  const db = await setup();
  await db.exec(SECURE_POLICIES);
  const upd = await as(db, 'authenticated', ALICE, `UPDATE public.notes SET body = 'x' WHERE user_id = $1`, [BOB]);
  assert.strictEqual(upd.affectedRows, 0);
  const del = await as(db, 'authenticated', ALICE, `DELETE FROM public.notes WHERE user_id = $1`, [BOB]);
  assert.strictEqual(del.affectedRows, 0);
});

test('8-3 ✅ Bobになりすましたメモの作成は拒否される（WITH CHECK）', async () => {
  const db = await setup();
  await db.exec(SECURE_POLICIES);
  await assert.rejects(
    as(db, 'authenticated', ALICE, `INSERT INTO public.notes (user_id, body) VALUES ($1, 'なりすまし')`, [BOB]),
    /row-level security/
  );
  const ok = await as(db, 'authenticated', ALICE, `INSERT INTO public.notes (user_id, body) VALUES ($1, '新しいメモ')`, [ALICE]);
  assert.strictEqual(ok.affectedRows, 1);
});

test('8-4 ✅ 自分の行の user_id を他人に付け替えることもできない', async () => {
  const db = await setup();
  await db.exec(SECURE_POLICIES);
  await assert.rejects(
    as(db, 'authenticated', ALICE, `UPDATE public.notes SET user_id = $1 WHERE user_id = $2`, [BOB, ALICE]),
    /row-level security/
  );
});
