// 第8章：BaaS（Supabase）の設定ミス ― 行レベルセキュリティ（RLS）の検証
// 本物のPostgres（PGlite）上に、Supabaseの anon / authenticated ロールと auth.uid() を簡易的に再現して確かめる。
// ※ auth.uid() はSupabaseの実装を模した簡易版です（JWTの sub を設定値から読む）。
const { describe, test } = require('node:test');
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
async function runAs(db, role, userId, sql, params = []) {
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

describe('第8章 BaaSの設定ミス', () => {
  describe('8-1 Supabaseの仕組み：データを守るのはRLS', () => {
    test('❌ 脆弱版：RLSが無効だと、未ログイン（anon）でも全員のメモが読めてしまう', async () => {
      const db = await setup();
      const res = await runAs(db, 'anon', null, 'SELECT body FROM public.notes ORDER BY id');
      assert.deepStrictEqual(res.rows.map((r) => r.body), ['Aliceのメモ', 'Bobのメモ']);
    });

    test('❌ 脆弱版：RLSが無効だと、AliceがBobのメモを書き換えられてしまう', async () => {
      const db = await setup();
      const res = await runAs(db, 'authenticated', ALICE,
        `UPDATE public.notes SET body = '書き換え' WHERE user_id = $1`, [BOB]);
      assert.strictEqual(res.affectedRows, 1); // Bobのメモが1件書き換わってしまう
    });
  });

  describe('8-2 エラーを消すための「誰でもOK」ポリシー', () => {
    test('❌ 脆弱版：「誰でもOK」のポリシーでは、未ログインでも全員のメモが読めてしまう', async () => {
      const db = await setup();
      await db.exec(`
        ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "allow all" ON public.notes FOR ALL USING (true) WITH CHECK (true);
      `);
      const res = await runAs(db, 'anon', null, 'SELECT body FROM public.notes');
      assert.strictEqual(res.rows.length, 2); // Alice と Bob の2件とも読めてしまう
    });
  });

  describe('8-3 正しいポリシーの書き方', () => {
    test('✅ 修正版：未ログインでは1件も読めず、Aliceは自分のメモだけを読める', async () => {
      const db = await setup();
      await db.exec(SECURE_POLICIES);
      const anon = await runAs(db, 'anon', null, 'SELECT body FROM public.notes');
      assert.strictEqual(anon.rows.length, 0);
      const alice = await runAs(db, 'authenticated', ALICE, 'SELECT body FROM public.notes');
      assert.deepStrictEqual(alice.rows.map((r) => r.body), ['Aliceのメモ']);
    });

    test('✅ 修正版：AliceがBobのメモを更新・削除しようとしても、0件になる', async () => {
      const db = await setup();
      await db.exec(SECURE_POLICIES);
      const updated = await runAs(db, 'authenticated', ALICE,
        `UPDATE public.notes SET body = 'x' WHERE user_id = $1`, [BOB]);
      assert.strictEqual(updated.affectedRows, 0);
      const deleted = await runAs(db, 'authenticated', ALICE,
        `DELETE FROM public.notes WHERE user_id = $1`, [BOB]);
      assert.strictEqual(deleted.affectedRows, 0);
    });

    test('✅ 修正版：Bobになりすましたメモの作成は拒否される（WITH CHECK）', async () => {
      const db = await setup();
      await db.exec(SECURE_POLICIES);
      await assert.rejects(
        runAs(db, 'authenticated', ALICE,
          `INSERT INTO public.notes (user_id, body) VALUES ($1, 'なりすまし')`, [BOB]),
        /row-level security/
      );
      // 自分の user_id なら作成できる
      const own = await runAs(db, 'authenticated', ALICE,
        `INSERT INTO public.notes (user_id, body) VALUES ($1, '新しいメモ')`, [ALICE]);
      assert.strictEqual(own.affectedRows, 1);
    });

    test('✅ 修正版：自分のメモの user_id を他人に付け替えることもできない', async () => {
      const db = await setup();
      await db.exec(SECURE_POLICIES);
      await assert.rejects(
        runAs(db, 'authenticated', ALICE,
          `UPDATE public.notes SET user_id = $1 WHERE user_id = $2`, [BOB, ALICE]),
        /row-level security/
      );
    });
  });
});
