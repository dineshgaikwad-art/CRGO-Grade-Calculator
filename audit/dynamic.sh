#!/usr/bin/env bash

set -euo pipefail

BASE_URL="${AUDIT_BASE_URL:-http://127.0.0.1:8091}"
REPORT_DIR="$(pwd)/full-audit-reports"

mkdir -p "$REPORT_DIR"

# Restrict active scanning to the isolated local application
if [[ "$BASE_URL" != "http://127.0.0.1:8091" ]]; then
  echo "ERROR: Audit must target the isolated local server."
  exit 1
fi

echo "Checking application availability..."

curl --fail --silent "$BASE_URL/healthz"

BASELINE_EXIT=0
ACTIVE_EXIT=0
BROWSER_EXIT=0

echo "Starting OWASP ZAP passive security scan..."

docker run --rm \
  --network host \
  -v "$REPORT_DIR:/zap/wrk/:rw" \
  ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py \
  -t "$BASE_URL" \
  -r zap-report.html \
  -J zap-report.json \
  -w zap-report.md \
  || BASELINE_EXIT=$?

echo "Starting OWASP ZAP active security scan..."

docker run --rm \
  --network host \
  -v "$REPORT_DIR:/zap/wrk/:rw" \
  ghcr.io/zaproxy/zaproxy:stable \
  zap-full-scan.py \
  -t "$BASE_URL" \
  -m 2 \
  -T 20 \
  -r zap-active-report.html \
  -J zap-active-report.json \
  -w zap-active-report.md \
  || ACTIVE_EXIT=$?

echo "Starting Playwright browser testing..."

npm install --no-save --package-lock=false @playwright/test

npx playwright install --with-deps chromium

npx playwright test audit/browser.spec.cjs \
  --reporter=json \
  > "$REPORT_DIR/playwright-report.json" \
  || BROWSER_EXIT=$?

echo "======================================"
echo "DYNAMIC SECURITY AUDIT SUMMARY"
echo "======================================"
echo "Passive scan exit code: $BASELINE_EXIT"
echo "Active scan exit code:  $ACTIVE_EXIT"
echo "Browser test exit code: $BROWSER_EXIT"
echo "======================================"

printf 'Passive scan: %s\nActive scan: %s\nBrowser tests: %s\n' \
  "$BASELINE_EXIT" \
  "$ACTIVE_EXIT" \
  "$BROWSER_EXIT" \
  > "$REPORT_DIR/dynamic-summary.txt"

if [[ "$BASELINE_EXIT" -ne 0 || \
      "$ACTIVE_EXIT" -ne 0 || \
      "$BROWSER_EXIT" -ne 0 ]]; then
  exit 1
fi

exit 0