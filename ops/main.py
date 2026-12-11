"""教材用の社内業務サーバー（solution ブランチ：多層修正済み）。

リモート接続の入口（edge）を通って社外から使う想定の、小さな業務 API。
データはすべて架空。実在のシステムを推定・再現したものではありません。

層2（認証・接続記録）：パスワード＋TOTP 必須、利用停止・共有アカウントの拒否、
                      5回連続失敗で15分ロック、全ログイン試行を追記専用の記録へ
層3（権限分離）      ：/admin/ は管理者だけ。パスワード要約は返さない
層4（バックアップ）  ：バックアップは定義者権限の関数を通してだけ取る・確かめる
"""
import base64
import binascii
import hashlib
import hmac
import logging
import os
import re
import secrets
import struct
import time
from datetime import date, datetime
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

SERVICE = "jusnity-remote-ops-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]

MAX_FAILURES = 5
LOCK_MINUTES = 15
SESSION_HOURS = 8
TOTP_STEP = 30
TOTP_DIGITS = 6
TOTP_WINDOW = 1  # 前後1区間（±30秒）の時計ずれまで許す

logger = logging.getLogger("lab_ops")
app = FastAPI(title="Lab Remote Ops", docs_url=None, redoc_url=None, openapi_url=None)

NO_STORE = {"Cache-Control": "no-store"}


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def to_jsonable(row: dict) -> dict:
    return {k: (v.isoformat() if isinstance(v, (date, datetime)) else v) for k, v in row.items()}


def deny(status: int, detail: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": detail}, headers=NO_STORE)


# ---------------------------------------------------------------- 層2：TOTP（RFC 6238）
def totp_at(secret_b32: str, counter: int) -> str:
    key = base64.b32decode(secret_b32.upper(), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** TOTP_DIGITS)
    return f"{code:0{TOTP_DIGITS}d}"


def totp_ok(secret_b32: Optional[str], otp: str) -> bool:
    if not secret_b32 or not re.fullmatch(r"\d{%d}" % TOTP_DIGITS, otp):
        return False
    now = int(time.time()) // TOTP_STEP
    try:
        return any(hmac.compare_digest(totp_at(secret_b32, now + d), otp) for d in range(-TOTP_WINDOW, TOTP_WINDOW + 1))
    except (binascii.Error, ValueError):
        return False


def record_access(conn, login_id: str, result: str, reason: str, source_ip: Optional[str]) -> None:
    # パスワードと TOTP の値は記録しない
    conn.execute(
        "INSERT INTO remote_access_log (login_id, result, reason, source_ip) VALUES (%s, %s, %s, %s)",
        (login_id[:64], result, reason, (source_ip or "")[:64] or None),
    )


def client_ip(request: Request) -> Optional[str]:
    # 業務サーバーには入口（edge）からしか届かないので、入口が付けた X-Real-IP を使う
    return request.headers.get("x-real-ip") or (request.client.host if request.client else None)


def session_account(conn, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    return conn.execute(
        """
        SELECT a.account_id, a.login_id, a.role
          FROM remote_sessions s JOIN remote_accounts a ON a.account_id = s.account_id
         WHERE s.session_token = %s
           AND s.expires_at > NOW()
           AND a.is_active AND NOT a.is_shared
        """,
        (token,),
    ).fetchone()


def require_admin(conn, authorization: Optional[str]):
    acc = session_account(conn, authorization)
    if not acc:
        return None, deny(401, "authentication_required")
    if acc["role"] != "admin":
        return None, deny(403, "forbidden")
    return acc, None


@app.get("/ready")
def ready():
    with get_conn() as conn:
        n = conn.execute("SELECT count(account_id) AS n FROM remote_accounts").fetchone()["n"]
    return {"service": SERVICE, "variant": VARIANT, "accounts_seeded": n}


# 層1：古い保守窓口（/maint/accounts）は削除した。入口でも中継しない


@app.post("/remote/login")
async def remote_login(request: Request):
    try:
        body = await request.json()
    except Exception:
        return deny(400, "invalid_json")
    if not isinstance(body, dict):
        return deny(400, "invalid_json")
    login_id = str(body.get("login_id") or "")[:64]
    password = str(body.get("password") or "")
    otp = str(body.get("otp") or "").strip()
    ip = client_ip(request)
    if not login_id or not password or len(password) > 256:
        return deny(400, "invalid_request")

    with get_conn() as conn:
        acc = conn.execute(
            """
            SELECT account_id, role, totp_secret, is_active, is_shared, failed_count,
                   (locked_until IS NOT NULL AND locked_until > NOW()) AS locked,
                   (password_hash = crypt(%s, password_hash)) AS password_ok
              FROM remote_accounts WHERE login_id = %s
            """,
            (password, login_id),
        ).fetchone()

        if not acc:
            record_access(conn, login_id, "failure", "unknown_account", ip)
            return deny(401, "invalid_credentials")
        if acc["locked"]:
            record_access(conn, login_id, "failure", "locked", ip)
            return deny(429, "account_locked")

        reason = None
        if not acc["password_ok"]:
            reason = "bad_password"
        elif not acc["is_active"]:
            reason = "inactive_account"
        elif acc["is_shared"]:
            reason = "shared_account"
        elif not acc["totp_secret"]:
            reason = "mfa_not_enrolled"
        elif not otp:
            reason = "otp_required"
        elif not totp_ok(acc["totp_secret"], otp):
            reason = "bad_otp"

        if reason:
            failed = acc["failed_count"] + 1
            conn.execute(
                """
                UPDATE remote_accounts
                   SET failed_count = %s,
                       locked_until = CASE WHEN %s >= %s THEN NOW() + make_interval(mins => %s) ELSE locked_until END
                 WHERE account_id = %s
                """,
                (failed, failed, MAX_FAILURES, LOCK_MINUTES, acc["account_id"]),
            )
            record_access(conn, login_id, "failure", reason, ip)
            detail = "mfa_required" if reason == "otp_required" else "invalid_credentials"
            return deny(401, detail)

        conn.execute(
            "UPDATE remote_accounts SET failed_count = 0, locked_until = NULL WHERE account_id = %s",
            (acc["account_id"],),
        )
        token = "rs_" + secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO remote_sessions (session_token, account_id, expires_at) VALUES (%s, %s, NOW() + make_interval(hours => %s))",
            (token, acc["account_id"], SESSION_HOURS),
        )
        record_access(conn, login_id, "success", "ok", ip)
    return JSONResponse(content={"session_token": token, "role": acc["role"]}, headers=NO_STORE)


@app.get("/remote/whoami")
def whoami(authorization: Optional[str] = Header(None)):
    with get_conn() as conn:
        acc = session_account(conn, authorization)
    if not acc:
        return deny(401, "authentication_required")
    return JSONResponse(content={"login_id": acc["login_id"], "role": acc["role"]}, headers=NO_STORE)


@app.get("/ops/orders/summary")
def orders_summary(authorization: Optional[str] = Header(None)):
    with get_conn() as conn:
        acc = session_account(conn, authorization)
        if not acc:
            return deny(401, "authentication_required")
        rows = conn.execute("SELECT order_code, item_name, status FROM orders ORDER BY order_id").fetchall()
    return JSONResponse(content={"count": len(rows), "orders": rows}, headers=NO_STORE)


# 層3：管理者だけ。パスワード要約（password_digest）は返さない（DB ロールも読めない）
@app.get("/admin/customers/export")
def customers_export(authorization: Optional[str] = Header(None)):
    with get_conn() as conn:
        _acc, err = require_admin(conn, authorization)
        if err:
            return err
        rows = conn.execute(
            """
            SELECT customer_code, full_name, birth_date, gender, address, phone, email, login_id
              FROM customers ORDER BY customer_id
            """
        ).fetchall()
    return JSONResponse(content={"count": len(rows), "customers": [to_jsonable(r) for r in rows]}, headers=NO_STORE)


# 層4：バックアップは持ち主の権限で動く関数を通してだけ取る
@app.post("/admin/backup/run")
def backup_run(authorization: Optional[str] = Header(None)):
    with get_conn() as conn:
        _acc, err = require_admin(conn, authorization)
        if err:
            return err
        row = conn.execute("SELECT snapshot_id, row_count FROM backup.take_snapshot()").fetchone()
    return JSONResponse(content={"snapshot_id": row["snapshot_id"], "rows": row["row_count"]}, headers=NO_STORE)


@app.get("/admin/backup/latest")
def backup_latest(authorization: Optional[str] = Header(None)):
    with get_conn() as conn:
        _acc, err = require_admin(conn, authorization)
        if err:
            return err
        row = conn.execute("SELECT snapshot_id, source_table, row_count, taken_at FROM backup.latest_summary()").fetchone()
    if not row:
        return deny(404, "no_snapshot")
    return JSONResponse(content=to_jsonable(row), headers=NO_STORE)
