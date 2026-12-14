#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

BASE_URL="${FDM_LIVE_URL:-http://77.87.50.212:2050}"
DB_PATH="${FDM_DB_PATH:-${ROOT_DIR}/data/app.db}"
KEY_PATH="${FDM_MASTER_KEY_PATH:-${ROOT_DIR}/data/master.key}"
MIN_CERT_DAYS="${FDM_MIN_CERT_DAYS:-30}"

echo "[1/5] Checking systemd user services..."
for svc in frps-deploy-manager frpc-fdm-baotoantech; do
  state="$(systemctl --user is-active "$svc" || true)"
  if [ "$state" != "active" ]; then
    echo "ERROR: service $svc is '$state' (expected 'active')" >&2
    exit 1
  fi
  echo "  $svc: $state"
done

echo "[2/5] Checking HTTP healthz and /login security headers at ${BASE_URL}..."
health_body="$(curl -fsS --max-time 8 "${BASE_URL}/healthz")"
if ! printf '%s' "$health_body" | grep -q '"ok"'; then
  echo "ERROR: unexpected /healthz body: $health_body" >&2
  exit 1
fi
echo "  /healthz: $health_body"

login_headers="$(curl -fsSI --max-time 8 "${BASE_URL}/login")"
status_line="$(printf '%s\n' "$login_headers" | head -n 1 | tr -d '\r')"
if ! printf '%s' "$status_line" | grep -q '200'; then
  echo "ERROR: GET/HEAD /login did not return 200: $status_line" >&2
  exit 1
fi
for hdr in Content-Security-Policy X-Frame-Options X-Content-Type-Options Referrer-Policy; do
  if ! printf '%s\n' "$login_headers" | grep -qi "^${hdr}:"; then
    echo "ERROR: missing required security header '${hdr}' on /login" >&2
    exit 1
  fi
done
echo "  /login: $status_line (all 4 security headers present)"

echo "[3/5] Checking data file permissions (0600)..."
for f in "$DB_PATH" "$KEY_PATH"; do
  if [ ! -f "$f" ]; then
    echo "ERROR: missing live state file: $f" >&2
    exit 1
  fi
  mode="$(stat -c '%a' "$f")"
  if [ "$mode" != "600" ]; then
    echo "ERROR: $f has mode $mode (expected 600)" >&2
    exit 1
  fi
  echo "  $f: mode $mode"
done

echo "[4/5] Running read-only SQLite quick_check and listing ready domains..."
domains="$(python3 - "$DB_PATH" <<'PY'
import sqlite3, sys
db_path = sys.argv[1]
conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
cur = conn.cursor()
qc = cur.execute("PRAGMA quick_check").fetchone()[0]
if qc != "ok":
    print(f"PRAGMA quick_check failed: {qc}", file=sys.stderr)
    sys.exit(1)
print("  PRAGMA quick_check: ok", file=sys.stderr)
rows = cur.execute("SELECT name, domain, domain2 FROM servers WHERE status = 'ready' ORDER BY id").fetchall()
for name, d1, d2 in rows:
    for d in (d1, d2):
        d = (d or "").strip()
        if d:
            print(f"{name}\t{d}")
PY
)"

echo "[5/5] Verifying live :443 TLS certificate expiry (>= ${MIN_CERT_DAYS} days)..."
if [ -z "$domains" ]; then
  echo "  (no ready domains found in DB)"
else
  while IFS=$'\t' read -r srv_name dom; do
    [ -z "$dom" ] && continue
    end_raw="$(timeout 10 openssl s_client -servername "$dom" -connect "${dom}:443" </dev/null 2>/dev/null \
      | openssl x509 -noout -enddate 2>/dev/null | sed 's/^notAfter=//')"
    if [ -z "$end_raw" ]; then
      echo "ERROR: failed to read :443 TLS certificate for ${dom} (${srv_name})" >&2
      exit 1
    fi
    days_left="$(python3 - "$end_raw" <<'PY'
from datetime import datetime, timezone
import sys
dt = datetime.strptime(sys.argv[1], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
days = (dt - datetime.now(timezone.utc)).total_seconds() / 86400.0
print(f"{days:.2f}")
PY
)"
    if ! awk -v d="$days_left" -v min="$MIN_CERT_DAYS" 'BEGIN { exit (d + 0 >= min + 0) ? 0 : 1 }'; then
      echo "ERROR: TLS cert for ${dom} (${srv_name}) expires in ${days_left} days (< ${MIN_CERT_DAYS})" >&2
      exit 1
    fi
    echo "  ${dom} (${srv_name}): ${days_left} days remaining (notAfter=${end_raw})"
  done <<< "$domains"
fi

echo "LIVE VERIFICATION PASSED."
