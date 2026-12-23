#!/usr/bin/env bash

set -euo pipefail

BASE_URL="${AUDIT_BASE_URL:-http://127.0.0.1:8091}"
REPORT_DIR="$(pwd)/full-audit-reports"

mkdir -p "$REPORT_DIR"

echo "Checking application availability..."

curl --fail --silent "$BASE_URL/healthz"

echo "Starting OWASP ZAP security scan..."

ZAP_EXIT=0

docker run --rm \
  --network host \
  -v "$REPORT_DIR:/zap/wrk/:rw" \
  ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py \
  -t "$BASE_URL" \
  -r zap-report.html \
  -J zap-report.json \
  -w zap-report.md \
  || ZAP_EXIT=$?

echo "OWASP ZAP exit code: $ZAP_EXIT"

echo "Starting Playwright browser testing..."

npm install --no-save --package-lock=false @playwright/test

npx playwright install --with-deps chromium

npx playwright test audit/browser.spec.cjs \
  --reporter=json \
  > "$REPORT_DIR/playwright-report.json"

exit "$ZAP_EXIT"