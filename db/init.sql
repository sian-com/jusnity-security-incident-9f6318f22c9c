-- 教材用の架空データのみ。実在の人物・企業・サービスとは関係ありません。
-- solution ブランチ（多層修正済み）：業務ロールは最小権限。バックアップは別ロールが持ち、業務ロールからは消せない。

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 層3：業務アプリの接続ロールは一般ロール（SUPERUSER・ロール作成・DB 作成・複製の権限なし）
CREATE ROLE ops_app LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS PASSWORD 'ops_app_demo_pass';
-- 層4：バックアップの持ち主。ログインできないロールにし、業務ロールとは分ける
CREATE ROLE lab_backup_owner NOLOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB;

-- リモート接続（社外から社内システムに入る入口）の利用者アカウント
CREATE TABLE remote_accounts (
    account_id     INTEGER PRIMARY KEY,
    login_id       TEXT NOT NULL UNIQUE,
    display_name   TEXT NOT NULL,
    password_hash  TEXT NOT NULL,
    totp_secret    TEXT,                       -- 多要素認証（TOTP）の登録情報。main では登録済みだが検証されない
    role           TEXT NOT NULL CHECK (role IN ('staff', 'admin')),
    is_active      BOOLEAN NOT NULL DEFAULT TRUE,  -- 退職・利用停止なら FALSE
    is_shared      BOOLEAN NOT NULL DEFAULT FALSE, -- 複数人で使い回す共有アカウント
    failed_count   INTEGER NOT NULL DEFAULT 0,
    locked_until   TIMESTAMPTZ
);

INSERT INTO remote_accounts (account_id, login_id, display_name, password_hash, totp_secret, role, is_active, is_shared) VALUES
    (1, 'staff01',      '田中 次郎（架空）',       crypt('Lab-Staff01-Pass',   gen_salt('bf', 6)), 'MFRGGZDFMZTWQ2LK', 'staff', TRUE,  FALSE),
    (2, 'admin01',      '小林 恵（架空）',         crypt('Lab-Admin01-Pass',   gen_salt('bf', 6)), 'ONSWG4TFOQYTEMZU', 'admin', TRUE,  FALSE),
    (3, 'staff02',      '加藤 誠（架空）',         crypt('Lab-Staff02-Pass',   gen_salt('bf', 6)), 'NBSWY3DPO5XXE3DE', 'staff', TRUE,  FALSE),
    (4, 'retired01',    '退職済み 利用者（架空）', crypt('Lab-Retired01-Pass', gen_salt('bf', 6)), 'GEZDGNBVGY3TQOJQ', 'staff', FALSE, FALSE),
    (5, 'maint_shared', '保守用 共有アカウント',   crypt('maint',              gen_salt('bf', 6)), NULL,               'admin', TRUE,  TRUE);

CREATE TABLE remote_sessions (
    session_token  TEXT PRIMARY KEY,
    account_id     INTEGER NOT NULL REFERENCES remote_accounts(account_id),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at     TIMESTAMPTZ NOT NULL
);

-- リモート接続の記録（接続監視用）。main ではアプリが何も書き込まない
CREATE TABLE remote_access_log (
    log_id      BIGSERIAL PRIMARY KEY,
    logged_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    login_id    TEXT NOT NULL,
    result      TEXT NOT NULL CHECK (result IN ('success', 'failure')),
    reason      TEXT NOT NULL,
    source_ip   TEXT
);

-- 社内サーバーに置かれた通販会員の情報（8項目、すべて架空）
CREATE TABLE customers (
    customer_id      INTEGER PRIMARY KEY,
    customer_code    TEXT NOT NULL UNIQUE,
    full_name        TEXT NOT NULL,
    birth_date       DATE NOT NULL,
    gender           TEXT NOT NULL,
    address          TEXT NOT NULL,
    phone            TEXT NOT NULL,
    email            TEXT NOT NULL,
    login_id         TEXT NOT NULL UNIQUE,
    password_digest  TEXT NOT NULL
);

INSERT INTO customers (customer_id, customer_code, full_name, birth_date, gender, address, phone, email, login_id, password_digest) VALUES
    (1, 'CU-0001', '山田 太郎', '1985-04-01', '男性', '東京都サンプル区架空町1-1-1', '090-0000-0011', 'taro.yamada@example.invalid',  'ec_yamada', crypt('Ec-Demo-Pass-01', gen_salt('bf', 6))),
    (2, 'CU-0002', '佐藤 花子', '1990-07-15', '女性', '東京都サンプル区架空町2-2-2', '090-0000-0022', 'hanako.sato@example.invalid', 'ec_sato',   crypt('Ec-Demo-Pass-02', gen_salt('bf', 6))),
    (3, 'CU-0003', '鈴木 一郎', '1978-12-24', '男性', '東京都サンプル区見本町3-3-3', '090-0000-0033', 'ichiro.suzuki@example.invalid','ec_suzuki', crypt('Ec-Demo-Pass-03', gen_salt('bf', 6))),
    (4, 'CU-0004', '高橋 美咲', '1995-02-10', '女性', '東京都サンプル区見本町4-4-4', '090-0000-0044', 'misaki.takahashi@example.invalid','ec_takahashi', crypt('Ec-Demo-Pass-04', gen_salt('bf', 6)));

-- 受注・出荷の業務データ（個人情報は含めない）
CREATE TABLE orders (
    order_id     INTEGER PRIMARY KEY,
    order_code   TEXT NOT NULL UNIQUE,
    customer_id  INTEGER NOT NULL REFERENCES customers(customer_id),
    item_name    TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('received', 'packed', 'shipped'))
);

INSERT INTO orders (order_id, order_code, customer_id, item_name, status) VALUES
    (1, 'OD-0001', 1, '架空スキンケアセット', 'shipped'),
    (2, 'OD-0002', 2, '架空ハンドクリーム',   'packed'),
    (3, 'OD-0003', 3, '架空シャンプー',       'received'),
    (4, 'OD-0004', 4, '架空化粧水',           'received'),
    (5, 'OD-0005', 1, '架空詰め替えパック',   'shipped');

-- バックアップ（受注データのスナップショット）。業務データと同じ DB・同じ権限の届く場所に置かれている
CREATE SCHEMA backup;

CREATE TABLE backup.snapshots (
    snapshot_id   BIGSERIAL PRIMARY KEY,
    taken_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    source_table  TEXT NOT NULL,
    row_count     INTEGER NOT NULL,
    payload       JSONB NOT NULL
);

INSERT INTO backup.snapshots (taken_at, source_table, row_count, payload)
SELECT NOW() - INTERVAL '2 days', 'orders', count(*), jsonb_agg(to_jsonb(o) ORDER BY o.order_id) FROM orders o;
INSERT INTO backup.snapshots (taken_at, source_table, row_count, payload)
SELECT NOW() - INTERVAL '1 day', 'orders', count(*), jsonb_agg(to_jsonb(o) ORDER BY o.order_id) FROM orders o;

-- ============================================================
-- 層4：バックアップを業務ロールの手の届かない持ち主に移す
-- ============================================================
ALTER SCHEMA backup OWNER TO lab_backup_owner;
ALTER TABLE backup.snapshots OWNER TO lab_backup_owner;
REVOKE ALL ON SCHEMA backup FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA backup FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA backup FROM PUBLIC;

-- 持ち主の権限で「取る」「最新を確かめる」ことだけを、業務ロールに許す（定義者権限の関数）
CREATE FUNCTION backup.take_snapshot()
RETURNS TABLE (snapshot_id BIGINT, row_count INTEGER)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    INSERT INTO backup.snapshots (source_table, row_count, payload)
    SELECT 'orders', count(*)::int, coalesce(jsonb_agg(to_jsonb(o) ORDER BY o.order_id), '[]'::jsonb)
      FROM public.orders o
    RETURNING snapshots.snapshot_id, snapshots.row_count;
$$;

CREATE FUNCTION backup.latest_summary()
RETURNS TABLE (snapshot_id BIGINT, source_table TEXT, row_count INTEGER, taken_at TIMESTAMPTZ)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT s.snapshot_id, s.source_table, s.row_count, s.taken_at
      FROM backup.snapshots s
     ORDER BY s.snapshot_id DESC
     LIMIT 1;
$$;

ALTER FUNCTION backup.take_snapshot() OWNER TO lab_backup_owner;
ALTER FUNCTION backup.latest_summary() OWNER TO lab_backup_owner;
REVOKE ALL ON FUNCTION backup.take_snapshot() FROM PUBLIC;
REVOKE ALL ON FUNCTION backup.latest_summary() FROM PUBLIC;

-- ============================================================
-- 層3：業務ロールの最小権限
-- ============================================================
REVOKE ALL ON DATABASE lab_ops FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_ops TO ops_app;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO ops_app, lab_backup_owner;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

-- ログインの判定に要る列だけ読み、失敗回数とロック期限だけ書ける
GRANT SELECT (account_id, login_id, password_hash, totp_secret, role, is_active, is_shared, failed_count, locked_until)
    ON remote_accounts TO ops_app;
GRANT UPDATE (failed_count, locked_until) ON remote_accounts TO ops_app;
GRANT SELECT, INSERT ON remote_sessions TO ops_app;

-- 層2：接続記録は追記だけ（業務ロールから読む・書き換える・消すことはできない）
GRANT INSERT (login_id, result, reason, source_ip) ON remote_access_log TO ops_app;
GRANT USAGE ON SEQUENCE remote_access_log_log_id_seq TO ops_app;

-- 会員情報はパスワード要約（password_digest）以外の列だけ読める。更新・削除はできない
GRANT SELECT (customer_id, customer_code, full_name, birth_date, gender, address, phone, email, login_id)
    ON customers TO ops_app;
GRANT SELECT ON orders TO ops_app;

-- バックアップは関数を通してだけ触れる
GRANT USAGE ON SCHEMA backup TO ops_app;
GRANT EXECUTE ON FUNCTION backup.take_snapshot() TO ops_app;
GRANT EXECUTE ON FUNCTION backup.latest_summary() TO ops_app;
GRANT SELECT ON public.orders TO lab_backup_owner;
