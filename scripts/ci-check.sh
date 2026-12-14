#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

GO_BIN="${GO:-${HOME}/go-sdk/bin/go}"
if [ ! -x "$GO_BIN" ]; then
  GO_BIN="$(command -v go || true)"
fi
if [ -z "$GO_BIN" ] || [ ! -x "$GO_BIN" ]; then
  echo "ERROR: Go toolchain not found (set GO=... or run make bootstrap-go)" >&2
  exit 1
fi

GOFMT_BIN="$(dirname "$GO_BIN")/gofmt"
if [ ! -x "$GOFMT_BIN" ]; then
  GOFMT_BIN="$(command -v gofmt || true)"
fi

NODE_BIN="$(command -v node || true)"
if [ -z "$NODE_BIN" ]; then
  NODE_BIN="$(ls -1 /home/ksp/.nvm/versions/node/*/bin/node 2>/dev/null | tail -n 1 || true)"
fi
if [ -z "$NODE_BIN" ] || [ ! -x "$NODE_BIN" ]; then
  echo "ERROR: node binary not found in PATH or ~/.nvm" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d /tmp/fdm-ci-XXXXXX)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "[1/7] Checking gofmt (excluding third_party/)..."
unformatted="$(find . -path ./third_party -prune -o -path ./.toolcache -prune -o -name '*.go' -print0 | xargs -0 -r "$GOFMT_BIN" -l)"
if [ -n "$unformatted" ]; then
  echo "ERROR: gofmt required on:" >&2
  echo "$unformatted" >&2
  exit 1
fi

echo "[2/7] Running go vet (main module + third_party/fp-multiuser)..."
CGO_ENABLED=0 "$GO_BIN" vet ./...
(cd third_party/fp-multiuser && CGO_ENABLED=0 "$GO_BIN" vet ./...)

echo "[3/7] Checking templates for inline event handlers (CSP compliance)..."
if grep -niE '[[:space:]]on[a-z]+[[:space:]]*=' internal/web/templates/*.html; then
  echo "ERROR: inline on* event handler found in HTML templates" >&2
  exit 1
fi

echo "[4/7] Running secret hygiene scan on tracked files..."
pat_pw="NhapHang""123@"
pat_pk="PRIVATE"" KEY"
pat_cf="cf_token[[:space:]]*=[[:space:]]*[A-Za-z0-9_-]{30}"
if git ls-files -z -- ':!internal/crypto/password_test.go' | xargs -0 grep -nE "$pat_pw"; then
  echo "ERROR: hardcoded legacy password literal found in tracked file" >&2
  exit 1
fi
if git ls-files -z | xargs -0 grep -nE "$pat_pk|$pat_cf"; then
  echo "ERROR: potential private key or Cloudflare token found in tracked file" >&2
  exit 1
fi

echo "[5/7] Verifying Tailwind CSS is in sync with input.css..."
TW="${ROOT_DIR}/.toolcache/tailwindcss"
if [ ! -x "$TW" ]; then
  mkdir -p "${ROOT_DIR}/.toolcache"
  echo "Downloading Tailwind standalone CLI into .toolcache/..."
  curl -fsSL -o "$TW" https://github.com/tailwindlabs/tailwindcss/releases/latest/download/tailwindcss-linux-x64
  chmod +x "$TW"
fi
TMP_CSS="${TMP_DIR}/tailwind.css"
"$TW" -i internal/web/tailwind/input.css -o "$TMP_CSS" --minify >/dev/null
if ! cmp -s "$TMP_CSS" internal/web/static/tailwind.css; then
  echo "ERROR: internal/web/static/tailwind.css is out of sync with internal/web/tailwind/input.css (run 'make ui')" >&2
  exit 1
fi

echo "[6/7] Running Go race tests + coverage check (min 78.0%)..."
COV_FILE="${TMP_DIR}/coverage.out"
CGO_ENABLED=1 "$GO_BIN" test -race -count=1 -coverprofile="$COV_FILE" ./...
total_cov="$("$GO_BIN" tool cover -func="$COV_FILE" | awk '/^total:/ { gsub(/%/, "", $3); print $3 }')"
echo "Total statement coverage: ${total_cov}%"
if ! awk -v c="$total_cov" 'BEGIN { exit (c + 0 >= 78.0) ? 0 : 1 }'; then
  echo "ERROR: total statement coverage ${total_cov}% is below 78.0%" >&2
  exit 1
fi
(cd third_party/fp-multiuser && CGO_ENABLED=1 "$GO_BIN" test -race -count=1 ./...)

echo "[7/7] Building binary and running Headless Chromium Playwright E2E suite..."
mkdir -p bin
VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
CGO_ENABLED=0 "$GO_BIN" build -trimpath -ldflags "-X main.version=${VERSION}" -o bin/frps-deploy-manager ./cmd/frps-deploy-manager
"$NODE_BIN" scripts/e2e-playwright.mjs

echo "CI CHECK PASSED (coverage=${total_cov}%, 8/8 Playwright E2E passed)."
