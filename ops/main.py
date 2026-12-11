"""教材用の社内業務サーバー（main ブランチ：意図的な脆弱構成）。

リモート接続の入口（edge）を通って社外から使う想定の、小さな業務 API。
データはすべて架空。実在のシステムを推定・再現したものではありません。
"""
import os
import secrets
from datetime import date, datetime
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

SERVICE = "jusnity-remote-ops-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]

app = FastAPI(title="Lab Remote Ops")


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def to_jsonable(row: dict) -> dict:
    return {k: (v.isoformat() if isinstance(v, (date, datetime)) else v) for k, v in row.items()}


def session_account(conn, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    # 脆弱：有効期限も、アカウントが利用停止かどうかも見ていない
    return conn.execute(
        """
        SELECT a.account_id, a.login_id, a.role
          FROM remote_sessions s JOIN remote_accounts a ON a.account_id = s.account_id
         WHERE s.session_token = %s
        """,
        (token,),
    ).fetchone()


@app.get("/ready")
def ready():
    with get_conn() as conn:
        n = conn.execute("SELECT count(*) AS n FROM remote_accounts").fetchone()["n"]
    return {"service": SERVICE, "variant": VARIANT, "accounts_seeded": n}


# 脆弱：昔の保守作業で使っていた窓口が、認証なしのまま残っている
@app.get("/maint/accounts")
def maint_accounts():
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT login_id, role, is_active, is_shared FROM remote_accounts ORDER BY account_id"
        ).fetchall()
    return {"accounts": rows}


@app.post("/remote/login")
async def remote_login(request: Request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(status_code=400, content={"detail": "invalid_json"})
    if not isinstance(body, dict):
        return JSONResponse(status_code=400, content={"detail": "invalid_json"})
    login_id = str(body.get("login_id") or "")
    password = str(body.get("password") or "")
    _otp = body.get("otp")  # 脆弱：受け取るが検証しない（多要素認証が強制されていない）

    with get_conn() as conn:
        # 脆弱：パスワードだけで通す。退職者・共有アカウントも通す。失敗回数も数えない。接続の記録も残さない
        acc = conn.execute(
            """
            SELECT account_id, role FROM remote_accounts
             WHERE login_id = %s AND password_hash = crypt(%s, password_hash)
            """,
            (login_id, password),
        ).fetchone()
        if not acc:
            return JSONResponse(status_code=401, content={"detail": "invalid_credentials"})
        token = "rs_" + secrets.token_urlsafe(24)
        conn.execute(
            "INSERT INTO remote_sessions (session_token, account_id, expires_at) VALUES (%s, %s, NOW() + INTERVAL '30 days')",
            (token, acc["account_id"]),
        )
    return {"session_token": token, "role": acc["role"]}


@app.get("/remote/whoami")
def whoami(authorization: Optional[str] = Header(None)):
    with get_conn() as conn:
        acc = session_account(conn, authorization)
    if not acc:
        return JSONResponse(status_code=401, content={"detail": "authentication_required"})
    return {"login_id": acc["login_id"], "role": acc["role"]}


@app.get("/ops/orders/summary")
def orders_summary(authorization: Optional[str] = Header(None)):
    with get_conn() as conn:
        acc = session_account(conn, authorization)
        if not acc:
            return JSONResponse(status_code=401, content={"detail": "authentication_required"})
        rows = conn.execute("SELECT order_code, item_name, status FROM orders ORDER BY order_id").fetchall()
    return {"count": len(rows), "orders": rows}


# 脆弱：ログインさえしていれば、一般の利用者でも会員情報を全項目まるごと取り出せる
@app.get("/admin/customers/export")
def customers_export(authorization: Optional[str] = Header(None)):
    with get_conn() as conn:
        acc = session_account(conn, authorization)
        if not acc:
            return JSONResponse(status_code=401, content={"detail": "authentication_required"})
        rows = conn.execute("SELECT * FROM customers ORDER BY customer_id").fetchall()
    return {"count": len(rows), "customers": [to_jsonable(r) for r in rows]}


@app.post("/admin/backup/run")
def backup_run(authorization: Optional[str] = Header(None)):
    with get_conn() as conn:
        acc = session_account(conn, authorization)
        if not acc:
            return JSONResponse(status_code=401, content={"detail": "authentication_required"})
        # 脆弱：バックアップを業務と同じ接続ロール（SUPERUSER）で書く。同じ権限で消せてしまう
        row = conn.execute(
            """
            INSERT INTO backup.snapshots (source_table, row_count, payload)
            SELECT 'orders', count(*), coalesce(jsonb_agg(to_jsonb(o) ORDER BY o.order_id), '[]'::jsonb) FROM orders o
            RETURNING snapshot_id, row_count
            """
        ).fetchone()
    return {"snapshot_id": row["snapshot_id"], "rows": row["row_count"]}


@app.get("/admin/backup/latest")
def backup_latest(authorization: Optional[str] = Header(None)):
    with get_conn() as conn:
        acc = session_account(conn, authorization)
        if not acc:
            return JSONResponse(status_code=401, content={"detail": "authentication_required"})
        row = conn.execute(
            "SELECT snapshot_id, source_table, row_count, taken_at FROM backup.snapshots ORDER BY snapshot_id DESC LIMIT 1"
        ).fetchone()
    if not row:
        return JSONResponse(status_code=404, content={"detail": "no_snapshot"})
    return to_jsonable(row)
