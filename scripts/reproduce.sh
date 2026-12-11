#!/usr/bin/env bash
# main ブランチ（脆弱構成）で、4つの層の穴がすべて残っていることを確かめる。
# 127.0.0.1 の自分のラボにだけ送る。第三者のシステムに向けて実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24780}"
DIRECT_PORT="${LAB_DIRECT_PORT:-24781}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-remote-ops-lab" and d.get("accounts_seeded")==5 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "jusnity-remote-ops-lab did not become ready on ${BASE_URL}"

db_query() {
  docker compose exec -T db psql -U postgres -d lab_ops -v ON_ERROR_STOP=1 -t -A -c "$1"
}
pre_logs="$(db_query "SELECT count(*) FROM remote_access_log;")"
[[ "$pre_logs" =~ ^[0-9]+$ ]] || fail "could not read remote_access_log (got '${pre_logs}')"

# login <login_id> <password> [otp] -> 応答本文を標準出力、HTTP ステータスを $TMP_DIR/code に書く
login() {
  local payload
  payload="$(python3 -c 'import json,sys; d={"login_id":sys.argv[1],"password":sys.argv[2]}; d.update({"otp":sys.argv[3]} if len(sys.argv)>3 else {}); print(json.dumps(d))' "$@")"
  curl -sS -m 5 -o "$TMP_DIR/login.json" -w '%{http_code}' -H 'Content-Type: application/json' -d "$payload" "${BASE_URL}/remote/login" > "$TMP_DIR/code"
  cat "$TMP_DIR/login.json"
}
token_of() {
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); t=d.get("session_token"); sys.exit(1) if not t else print(t)' "$TMP_DIR/login.json"
}

echo "=== [1] Layer 1 (edge/network): direct backend port and legacy maintenance path are reachable ==="
direct="$(curl -fsS -m 3 "http://127.0.0.1:${DIRECT_PORT}/ready" || true)"
printf '%s' "$direct" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-remote-ops-lab" else 1)' 2>/dev/null \
  || fail "expected the ops server to answer directly on 127.0.0.1:${DIRECT_PORT}"
curl -fsS -m 5 "${BASE_URL}/maint/accounts" > "$TMP_DIR/maint.json" || fail "legacy maintenance path did not answer"
python3 - "$TMP_DIR/maint.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
ids = [a.get("login_id") for a in d.get("accounts", [])]
if ids != ["staff01", "admin01", "staff02", "retired01", "maint_shared"]:
    sys.exit(f"FAIL: unexpected account list {ids}")
print(f"REPRODUCED [1]: direct port answered, and /maint/accounts listed {len(ids)} remote accounts without any login.")
PY

echo "=== [2] Layer 2 (authentication): password-only, retired and shared accounts can log in; no lockout; no access log ==="
login staff01 Lab-Staff01-Pass > /dev/null
[[ "$(cat "$TMP_DIR/code")" == "200" ]] || fail "staff01 password-only login expected 200, got $(cat "$TMP_DIR/code")"
STAFF_TOKEN="$(token_of)" || fail "staff01 got no session token"

login retired01 Lab-Retired01-Pass > /dev/null
[[ "$(cat "$TMP_DIR/code")" == "200" ]] || fail "retired01 login expected 200 on main, got $(cat "$TMP_DIR/code")"

login maint_shared maint > /dev/null
[[ "$(cat "$TMP_DIR/code")" == "200" ]] || fail "maint_shared/maint login expected 200 on main, got $(cat "$TMP_DIR/code")"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("role")=="admin" else 1)' "$TMP_DIR/login.json" \
  || fail "maint_shared expected admin role"

for _ in $(seq 1 6); do
  login staff02 wrong-password > /dev/null
  [[ "$(cat "$TMP_DIR/code")" == "401" ]] || fail "wrong password expected 401, got $(cat "$TMP_DIR/code")"
done
login staff02 Lab-Staff02-Pass > /dev/null
[[ "$(cat "$TMP_DIR/code")" == "200" ]] || fail "staff02 expected to log in after 6 failures (no lockout on main), got $(cat "$TMP_DIR/code")"

post_logs="$(db_query "SELECT count(*) FROM remote_access_log;")"
[[ "$post_logs" == "$pre_logs" ]] || fail "expected no new remote_access_log rows on main (pre=${pre_logs}, post=${post_logs})"
echo "REPRODUCED [2]: password-only / retired / shared(maint) logins succeeded, 6 failures did not lock staff02, and 0 access-log rows were written."

echo "=== [3] Layer 3 (privilege): a staff session exports every customer field; DB role is SUPERUSER; ops runs as root ==="
code="$(curl -sS -m 5 -o "$TMP_DIR/export.json" -w '%{http_code}' -H "Authorization: Bearer ${STAFF_TOKEN}" "${BASE_URL}/admin/customers/export")"
[[ "$code" == "200" ]] || fail "staff export expected 200 on main, got ${code}"
python3 - "$TMP_DIR/export.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
rows = d.get("customers", [])
need = {"full_name", "birth_date", "gender", "address", "phone", "email", "login_id", "password_digest"}
if len(rows) != 4 or not all(need <= set(r) for r in rows) or rows[0].get("full_name") != "山田 太郎":
    sys.exit(f"FAIL: unexpected export body (rows={len(rows)})")
print("REPRODUCED [3a]: staff01 exported 4 customers with all 8 stored items (incl. password_digest).")
PY
is_super="$(docker compose exec -T ops python3 -c 'import os,psycopg; c=psycopg.connect(os.environ["DATABASE_URL"]); print(c.execute("SELECT usesuper FROM pg_user WHERE usename=current_user").fetchone()[0])')"
[[ "$is_super" == "True" ]] || fail "expected ops_app to be SUPERUSER on main, got '${is_super}'"
pid1_uid="$(docker compose exec -T ops python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
[[ "$pid1_uid" == "0" ]] || fail "expected ops PID 1 to run as root on main, got uid=${pid1_uid}"
echo "REPRODUCED [3b]: ops_app is SUPERUSER and the ops process runs as uid 0."

echo "=== [4] Layer 4 (backup): the app's own DB credentials can erase every backup snapshot (rolled back) ==="
docker compose exec -T ops python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM backup.snapshots")
        before = cur.fetchone()[0]
        cur.execute("DELETE FROM backup.snapshots")
        deleted = cur.rowcount
    conn.rollback()  # 演習なので実際には消さずに戻す
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM backup.snapshots")
        after = cur.fetchone()[0]
if before < 2 or deleted != before or after != before:
    sys.exit(f"FAIL: expected app role to be able to delete all snapshots (before={before}, deleted={deleted}, after={after})")
print(f"REPRODUCED [4]: app credentials could DELETE all {deleted} backup snapshots (transaction rolled back, {after} remain).")
PY

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
