#!/usr/bin/env bash
# solution ブランチ（多層修正済み）で、4つの層を1層ずつ確かめる。どれか1層でも修正を戻すと失敗する。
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
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-remote-ops-lab" and d.get("variant")=="hardened-solution" and d.get("accounts_seeded")==5 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "jusnity-remote-ops-lab (hardened-solution) did not become ready on ${BASE_URL}"

db_query() {
  docker compose exec -T db psql -U postgres -d lab_ops -v ON_ERROR_STOP=1 -t -A -c "$1"
}

# TOTP（RFC 6238、30秒・6桁・SHA-1）を今の時刻で計算する。$2=bad なら、前後1区間のどれとも違う値を返す
otp_for() {
  python3 - "$1" "${2:-good}" <<'PY'
import base64, hashlib, hmac, struct, sys, time
secret, mode = sys.argv[1], sys.argv[2]
def at(c):
    d = hmac.new(base64.b32decode(secret), struct.pack(">Q", c), hashlib.sha1).digest()
    o = d[-1] & 0x0F
    return f"{(struct.unpack('>I', d[o:o+4])[0] & 0x7FFFFFFF) % 1000000:06d}"
now = int(time.time()) // 30
if mode == "good":
    print(at(now))
else:
    valid = {at(now + k) for k in range(-2, 3)}
    print(next(f"{n:06d}" for n in range(1000000) if f"{n:06d}" not in valid))
PY
}

# login <login_id> <password> [otp]：本文は $TMP_DIR/login.json、ステータスを標準出力
login() {
  local payload
  payload="$(python3 -c 'import json,sys; d={"login_id":sys.argv[1],"password":sys.argv[2]}; d.update({"otp":sys.argv[3]} if len(sys.argv)>3 else {}); print(json.dumps(d))' "$@")"
  curl -sS -m 5 -o "$TMP_DIR/login.json" -w '%{http_code}' -H 'Content-Type: application/json' -d "$payload" "${BASE_URL}/remote/login"
}
expect_body() {  # expect_body <file> <exact JSON>
  python3 - "$1" "$2" <<'PY'
import json, sys
got = json.load(open(sys.argv[1]))
want = json.loads(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: body {got} != {want}")
PY
}
token_of() {
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); t=d.get("session_token"); sys.exit(1) if not t else print(t)' "$TMP_DIR/login.json"
}

S_STAFF01="MFRGGZDFMZTWQ2LK"; S_ADMIN01="ONSWG4TFOQYTEMZU"; S_STAFF02="NBSWY3DPO5XXE3DE"; S_RETIRED01="GEZDGNBVGY3TQOJQ"

# ---------------------------------------------------------------------------
echo "=== [1] Layer 1: edge/network — direct port closed, edge allowlist only, DB isolated ==="
set +e
curl -sS -m 3 -o /dev/null "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null
direct_rc=$?
set -e
[[ "$direct_rc" -eq 7 ]] || fail "expected connection refused (curl rc=7) on direct port ${DIRECT_PORT}, got rc=${direct_rc}"

for path in /maint/accounts /openapi.json /docs /; do
  code="$(curl -sS -m 5 -o "$TMP_DIR/edge.json" -w '%{http_code}' "${BASE_URL}${path}")"
  [[ "$code" == "404" ]] || fail "expected edge to return 404 for ${path}, got ${code}"
  expect_body "$TMP_DIR/edge.json" '{"detail":"not_found_at_edge"}' || fail "path ${path} was not stopped at the edge"
done
if grep -q "maint_shared" "$TMP_DIR/edge.json"; then fail "account list leaked through edge"; fi

ops_cid="$(docker compose ps -q ops)"; db_cid="$(docker compose ps -q db)"; edge_cid="$(docker compose ps -q edge)"
[[ -n "$ops_cid" && -n "$db_cid" && -n "$edge_cid" ]] || fail "could not find running ops/db/edge containers"
python3 - "$ops_cid" "$db_cid" "$edge_cid" "$PORT" <<'PY'
import json, subprocess, sys
ops, db, edge, port = sys.argv[1:5]
def insp(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))
for name, cid in (("ops", ops), ("db", db)):
    p = insp(cid, "{{json .NetworkSettings.Ports}}")
    if any(v for v in p.values()):
        sys.exit(f"FAIL: {name} publishes host ports: {p}")
ep = insp(edge, "{{json .NetworkSettings.Ports}}")
published = {k: v for k, v in ep.items() if v}
b = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: edge must publish only 127.0.0.1:{port}->8080: {ep}")
edge_nets = set(insp(edge, "{{json .NetworkSettings.Networks}}"))
db_nets = set(insp(db, "{{json .NetworkSettings.Networks}}"))
if edge_nets & db_nets:
    sys.exit(f"FAIL: edge shares a network with db: {edge_nets & db_nets}")
for net in db_nets:
    internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", net], text=True).strip()
    if internal != "true":
        sys.exit(f"FAIL: db network {net} is not internal")
print("PASS [1]: direct port refused, edge publishes only 127.0.0.1:%s, non-allowlisted paths stop at edge, db on internal network not shared with edge." % port)
PY

# ---------------------------------------------------------------------------
echo "=== [2] Layer 2: authentication — TOTP required, inactive/shared rejected, lockout, append-only access log ==="
# 試験の前提をそろえる（再実行でもロック状態から始めないように、管理者権限でロックを解く）
db_query "UPDATE remote_accounts SET failed_count = 0, locked_until = NULL WHERE login_id IN ('staff01','admin01','staff02');" > /dev/null
start_log_id="$(db_query "SELECT coalesce(max(log_id), 0) FROM remote_access_log;")"
[[ "$start_log_id" =~ ^[0-9]+$ ]] || fail "could not read remote_access_log"

used_otps=()
code="$(login staff01 Lab-Staff01-Pass)"
[[ "$code" == "401" ]] || fail "staff01 password-only login expected 401, got ${code}"
expect_body "$TMP_DIR/login.json" '{"detail":"mfa_required"}'

bad_otp="$(otp_for "$S_STAFF01" bad)"; used_otps+=("$bad_otp")
code="$(login staff01 Lab-Staff01-Pass "$bad_otp")"
[[ "$code" == "401" ]] || fail "staff01 wrong OTP expected 401, got ${code}"
expect_body "$TMP_DIR/login.json" '{"detail":"invalid_credentials"}'

otp="$(otp_for "$S_STAFF01")"; used_otps+=("$otp")
code="$(login staff01 Wrong-Pass "$otp")"
[[ "$code" == "401" ]] || fail "staff01 wrong password expected 401, got ${code}"
expect_body "$TMP_DIR/login.json" '{"detail":"invalid_credentials"}'

otp="$(otp_for "$S_STAFF01")"; used_otps+=("$otp")
code="$(login staff01 Lab-Staff01-Pass "$otp")"
[[ "$code" == "200" ]] || fail "staff01 password+TOTP expected 200, got ${code}"
STAFF_TOKEN="$(token_of)" || fail "staff01 got no session token"

otp="$(otp_for "$S_ADMIN01")"; used_otps+=("$otp")
code="$(login admin01 Lab-Admin01-Pass "$otp")"
[[ "$code" == "200" ]] || fail "admin01 password+TOTP expected 200, got ${code}"
ADMIN_TOKEN="$(token_of)" || fail "admin01 got no session token"
python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("role")=="admin" else 1)' "$TMP_DIR/login.json" || fail "admin01 role mismatch"

otp="$(otp_for "$S_RETIRED01")"; used_otps+=("$otp")
code="$(login retired01 Lab-Retired01-Pass "$otp")"
[[ "$code" == "401" ]] || fail "retired01 (inactive) expected 401, got ${code}"
expect_body "$TMP_DIR/login.json" '{"detail":"invalid_credentials"}'

code="$(login maint_shared maint)"
[[ "$code" == "401" ]] || fail "maint_shared (shared) expected 401, got ${code}"
expect_body "$TMP_DIR/login.json" '{"detail":"invalid_credentials"}'

code="$(login nobody01 whatever-pass)"
[[ "$code" == "401" ]] || fail "unknown account expected 401, got ${code}"

for i in 1 2 3 4 5; do
  code="$(login staff02 "Wrong-Pass-${i}")"
  [[ "$code" == "401" ]] || fail "staff02 failure #${i} expected 401, got ${code}"
done
otp="$(otp_for "$S_STAFF02")"; used_otps+=("$otp")
code="$(login staff02 Lab-Staff02-Pass "$otp")"
[[ "$code" == "429" ]] || fail "staff02 after 5 failures expected 429 (locked) even with correct credentials, got ${code}"
expect_body "$TMP_DIR/login.json" '{"detail":"account_locked"}'

code="$(curl -sS -m 5 -o "$TMP_DIR/who.json" -w '%{http_code}' -H "Authorization: Bearer ${STAFF_TOKEN}" "${BASE_URL}/remote/whoami")"
[[ "$code" == "200" ]] || fail "whoami with staff01 session expected 200, got ${code}"
expect_body "$TMP_DIR/who.json" '{"login_id":"staff01","role":"staff"}'
code="$(curl -sS -m 5 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer rs_not_a_real_token" "${BASE_URL}/remote/whoami")"
[[ "$code" == "401" ]] || fail "whoami with invalid token expected 401, got ${code}"

db_query "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT to_jsonb(l) - 'logged_at' - 'log_id' AS row FROM remote_access_log l WHERE log_id > ${start_log_id} ORDER BY log_id) t;" > "$TMP_DIR/access_log.json"
python3 - "$TMP_DIR/access_log.json" "${used_otps[@]}" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
rows = [r["row"] for r in json.loads(raw)]
expected = [
    ("staff01", "failure", "otp_required"),
    ("staff01", "failure", "bad_otp"),
    ("staff01", "failure", "bad_password"),
    ("staff01", "success", "ok"),
    ("admin01", "success", "ok"),
    ("retired01", "failure", "inactive_account"),
    ("maint_shared", "failure", "shared_account"),
    ("nobody01", "failure", "unknown_account"),
] + [("staff02", "failure", "bad_password")] * 5 + [("staff02", "failure", "locked")]
actual = [(r.get("login_id"), r.get("result"), r.get("reason")) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: access log mismatch\nexpected({len(expected)}): {expected}\nactual({len(actual)}): {actual}")
if not all(r.get("source_ip") for r in rows):
    sys.exit("FAIL: source_ip missing in access log")
secrets = ["Lab-Staff01-Pass", "Lab-Admin01-Pass", "Lab-Staff02-Pass", "Lab-Retired01-Pass", "Wrong-Pass", "whatever-pass", *sys.argv[2:]]
for s in secrets:
    if s in raw:
        sys.exit(f"FAIL: secret value {s!r} leaked into remote_access_log")
non_login = json.dumps([{k: v for k, v in r.items() if k != "login_id"} for r in rows], ensure_ascii=False)
if "maint" in non_login:
    sys.exit("FAIL: secret value 'maint' leaked into remote_access_log")
print(f"PASS [2]: all {len(actual)} login attempts matched 1-to-1 in remote_access_log with source IP and no password/TOTP values.")
PY

docker compose exec -T ops python3 - <<'PY'
import os, sys, psycopg
checks = [
    ("log_select", "SELECT * FROM remote_access_log LIMIT 1"),
    ("log_update", "UPDATE remote_access_log SET result = 'success'"),
    ("log_delete", "DELETE FROM remote_access_log"),
    ("log_truncate", "TRUNCATE remote_access_log"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql in checks:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            conn.execute("ROLLBACK")
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} sqlstate={exc.sqlstate}")
print("PASS [2b]: app role cannot read, update, delete or truncate remote_access_log (42501).")
PY

# ---------------------------------------------------------------------------
echo "=== [3] Layer 3: privilege separation — admin-only export, least-privilege DB role, non-root ops ==="
code="$(curl -sS -m 5 -o "$TMP_DIR/r.json" -w '%{http_code}' "${BASE_URL}/admin/customers/export")"
[[ "$code" == "401" ]] || fail "unauthenticated export expected 401, got ${code}"
expect_body "$TMP_DIR/r.json" '{"detail":"authentication_required"}'

for spec in "GET:/admin/customers/export" "POST:/admin/backup/run" "GET:/admin/backup/latest"; do
  method="${spec%%:*}"; path="${spec#*:}"
  code="$(curl -sS -m 5 -X "$method" -o "$TMP_DIR/r.json" -w '%{http_code}' -H "Authorization: Bearer ${STAFF_TOKEN}" "${BASE_URL}${path}")"
  [[ "$code" == "403" ]] || fail "staff01 ${spec} expected 403, got ${code}"
  expect_body "$TMP_DIR/r.json" '{"detail":"forbidden"}'
done

code="$(curl -sS -m 5 -o "$TMP_DIR/orders.json" -w '%{http_code}' -H "Authorization: Bearer ${STAFF_TOKEN}" "${BASE_URL}/ops/orders/summary")"
[[ "$code" == "200" ]] || fail "staff01 orders summary expected 200, got ${code}"
code="$(curl -sS -m 5 -D "$TMP_DIR/export_hdr.txt" -o "$TMP_DIR/export.json" -w '%{http_code}' -H "Authorization: Bearer ${ADMIN_TOKEN}" "${BASE_URL}/admin/customers/export")"
[[ "$code" == "200" ]] || fail "admin01 export expected 200, got ${code}"
python3 - "$TMP_DIR/orders.json" "$TMP_DIR/export.json" "$TMP_DIR/export_hdr.txt" <<'PY'
import json, sys
orders = json.load(open(sys.argv[1]))
if orders.get("count") != 5 or [o["order_code"] for o in orders["orders"]] != [f"OD-000{i}" for i in range(1, 6)]:
    sys.exit(f"FAIL: unexpected orders summary {orders}")
exp = json.load(open(sys.argv[2]))
rows = exp.get("customers", [])
keys = {"customer_code", "full_name", "birth_date", "gender", "address", "phone", "email", "login_id"}
if exp.get("count") != 4 or len(rows) != 4 or any(set(r) != keys for r in rows):
    sys.exit(f"FAIL: admin export shape mismatch: {[sorted(r) for r in rows]}")
if rows[0]["full_name"] != "山田 太郎" or rows[1]["phone"] != "090-0000-0022":
    sys.exit("FAIL: admin export content mismatch")
if "cache-control: no-store" not in open(sys.argv[3]).read().lower():
    sys.exit("FAIL: admin export lacks Cache-Control: no-store")
print("PASS [3a]: staff blocked from /admin/ (403), staff orders summary OK, admin export returns 8 fields without password_digest.")
PY

docker compose exec -T ops python3 - <<'PY'
import os, sys, psycopg
checks = [
    ("delete_customers", "DELETE FROM customers"),
    ("update_customers", "UPDATE customers SET email = 'x@example.invalid'"),
    ("read_password_digest", "SELECT password_digest FROM customers LIMIT 1"),
    ("truncate_orders", "TRUNCATE orders"),
    ("delete_orders", "DELETE FROM orders"),
    ("drop_orders", "DROP TABLE orders"),
    ("escalate_role", "UPDATE remote_accounts SET role = 'admin' WHERE login_id = 'staff01'"),
    ("reactivate_account", "UPDATE remote_accounts SET is_active = TRUE WHERE login_id = 'retired01'"),
    ("create_table", "CREATE TABLE public.lab_probe (x int)"),
    ("read_server_file", "SELECT pg_read_file('/etc/hostname')"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    flags = conn.execute("SELECT rolsuper, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname = current_user").fetchone()
    if flags != (False, False, False):
        sys.exit(f"FAIL: app role flags (super, createrole, createdb) = {flags}")
    for label, sql in checks:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            conn.execute("ROLLBACK")
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} sqlstate={exc.sqlstate}")
print(f"PASS [3b]: app role is not superuser and all {len(checks)} out-of-scope operations were denied with 42501.")
PY

pid1_uid="$(docker compose exec -T ops python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
[[ "$pid1_uid" =~ ^[0-9]+$ && "$pid1_uid" != "0" ]] || fail "ops PID 1 must not run as root (uid=${pid1_uid})"
python3 - "$ops_cid" <<'PY'
import json, subprocess, sys
hc = json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .HostConfig}}", sys.argv[1]], text=True))
if "ALL" not in (hc.get("CapDrop") or []):
    sys.exit(f"FAIL: ops CapDrop={hc.get('CapDrop')}")
if not any(o.replace("=", ":") == "no-new-privileges:true" for o in (hc.get("SecurityOpt") or [])):
    sys.exit(f"FAIL: ops SecurityOpt={hc.get('SecurityOpt')}")
PY
echo "PASS [3c]: ops runs as uid ${pid1_uid} with all capabilities dropped and no-new-privileges."

# ---------------------------------------------------------------------------
echo "=== [4] Layer 4: backup protection — app role cannot alter backups; admin backup & latest still work ==="
before="$(db_query "SELECT count(*) FROM backup.snapshots;")"
[[ "$before" =~ ^[0-9]+$ && "$before" -ge 2 ]] || fail "expected seeded snapshots, got '${before}'"

docker compose exec -T ops python3 - <<'PY'
import os, sys, psycopg
checks = [
    ("snap_delete", "DELETE FROM backup.snapshots"),
    ("snap_update", "UPDATE backup.snapshots SET payload = '[]'::jsonb"),
    ("snap_truncate", "TRUNCATE backup.snapshots"),
    ("snap_insert_forged", "INSERT INTO backup.snapshots (source_table, row_count, payload) VALUES ('orders', 0, '[]')"),
    ("snap_select", "SELECT payload FROM backup.snapshots LIMIT 1"),
    ("snap_drop", "DROP TABLE backup.snapshots"),
    ("schema_drop", "DROP SCHEMA backup CASCADE"),
    ("func_replace", "CREATE OR REPLACE FUNCTION backup.latest_summary() RETURNS TABLE (snapshot_id BIGINT, source_table TEXT, row_count INTEGER, taken_at TIMESTAMPTZ) LANGUAGE sql AS $$ SELECT 0::bigint, ''::text, 0, now() $$"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql in checks:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            conn.execute("ROLLBACK")
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} sqlstate={exc.sqlstate}")
print(f"PASS [4a]: all {len(checks)} direct backup tampering attempts by the app role were denied with 42501.")
PY

mid="$(db_query "SELECT count(*) FROM backup.snapshots;")"
[[ "$mid" == "$before" ]] || fail "snapshot count changed after tampering attempts (${before} -> ${mid})"
code="$(curl -sS -m 5 -X POST -o "$TMP_DIR/bk.json" -w '%{http_code}' -H "Authorization: Bearer ${ADMIN_TOKEN}" "${BASE_URL}/admin/backup/run")"
[[ "$code" == "200" ]] || fail "admin01 backup run expected 200, got ${code}"
code="$(curl -sS -m 5 -o "$TMP_DIR/latest.json" -w '%{http_code}' -H "Authorization: Bearer ${ADMIN_TOKEN}" "${BASE_URL}/admin/backup/latest")"
[[ "$code" == "200" ]] || fail "admin01 backup latest expected 200, got ${code}"
after="$(db_query "SELECT count(*) FROM backup.snapshots;")"
[[ "$after" -eq $((before + 1)) ]] || fail "expected exactly one new snapshot (${before} -> ${after})"
snap_info="$(db_query "SELECT snapshot_id || ':' || row_count || ':' || jsonb_array_length(payload) || ':' || (SELECT count(*) FROM orders) FROM backup.snapshots ORDER BY snapshot_id DESC LIMIT 1;")"
python3 - "$TMP_DIR/bk.json" "$TMP_DIR/latest.json" "$snap_info" <<'PY'
import json, sys
bk = json.load(open(sys.argv[1])); latest = json.load(open(sys.argv[2]))
sid, rc, plen, orders = (int(x) for x in sys.argv[3].split(":"))
if not (bk.get("snapshot_id") == sid == latest.get("snapshot_id") and bk.get("rows") == rc == plen == orders == latest.get("row_count") == 5):
    sys.exit(f"FAIL: backup mismatch bk={bk} latest={latest} db={sys.argv[3]}")
if latest.get("source_table") != "orders":
    sys.exit(f"FAIL: unexpected source_table {latest}")
print(f"PASS [4b]: admin backup created snapshot {sid} with {rc} orders (payload verified), and /admin/backup/latest reports it.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
