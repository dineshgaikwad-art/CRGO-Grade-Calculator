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
AUDIT_FAILED=0
AUDIT_WARNINGS=0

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

# Evaluate OWASP ZAP results
evaluate_zap() {
  local SCAN_NAME="$1"
  local EXIT_CODE="$2"

  case "$EXIT_CODE" in
    0)
      echo "$SCAN_NAME: PASSED"
      ;;
    1)
      echo "::error::$SCAN_NAME detected configured security failures."
      AUDIT_FAILED=1
      ;;
    2)
      echo "::warning::$SCAN_NAME completed with security warnings."
      AUDIT_WARNINGS=1
      ;;
    *)
      echo "::error::$SCAN_NAME execution failed with exit code $EXIT_CODE."
      AUDIT_FAILED=1
      ;;
  esac
}

evaluate_zap "Passive security scan" "$BASELINE_EXIT"
evaluate_zap "Active security scan" "$ACTIVE_EXIT"

# Verify browser tests
if [[ "$BROWSER_EXIT" -ne 0 ]]; then
  echo "::error::Playwright browser tests failed."
  AUDIT_FAILED=1
fi

# Verify expected reports were generated
for REPORT in \
  zap-report.json \
  zap-active-report.json \
  playwright-report.json
do
  if [[ ! -s "$REPORT_DIR/$REPORT" ]]; then
    echo "::error::Missing or empty report: $REPORT"
    AUDIT_FAILED=1
  fi
done

# Determine final audit status
if [[ "$AUDIT_FAILED" -eq 1 ]]; then
  FINAL_STATUS="FAILED"
elif [[ "$AUDIT_WARNINGS" -eq 1 ]]; then
  FINAL_STATUS="COMPLETED WITH SECURITY WARNINGS"
else
  FINAL_STATUS="PASSED"
fi

echo "======================================"
echo "DYNAMIC SECURITY AUDIT SUMMARY"
echo "======================================"
echo "Passive scan exit code: $BASELINE_EXIT"
echo "Active scan exit code:  $ACTIVE_EXIT"
echo "Browser test exit code: $BROWSER_EXIT"
echo "Final status: $FINAL_STATUS"
echo "======================================"

printf 'Passive scan: %s\nActive scan: %s\nBrowser tests: %s\nFinal status: %s\n' \
  "$BASELINE_EXIT" \
  "$ACTIVE_EXIT" \
  "$BROWSER_EXIT" \
  "$FINAL_STATUS" \
  > "$REPORT_DIR/dynamic-summary.txt"

# Display results in GitHub Actions summary
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "## Dynamic Security Audit"
    echo ""
    echo "| Test | Exit Code |"
    echo "|---|---|"
    echo "| OWASP ZAP Passive Scan | $BASELINE_EXIT |"
    echo "| OWASP ZAP Active Scan | $ACTIVE_EXIT |"
    echo "| Playwright Browser Tests | $BROWSER_EXIT |"
    echo ""
    echo "**Final Status: $FINAL_STATUS**"
    echo ""
    echo "Security warnings remain documented in the audit reports."
  } >> "$GITHUB_STEP_SUMMARY"
fi

exit "$AUDIT_FAILED"