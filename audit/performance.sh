#!/usr/bin/env bash

set -euo pipefail

BASE_URL="${AUDIT_BASE_URL:-http://127.0.0.1:8091}"
REPORT_DIR="$(pwd)/full-audit-reports"

mkdir -p "$REPORT_DIR"

echo "Checking application availability..."

curl --fail --silent "$BASE_URL/healthz"

echo "Running application load test..."

npx --yes autocannon@8.0.0 \
  -c 20 \
  -d 30 \
  -j \
  "$BASE_URL/" \
  > "$REPORT_DIR/performance-load.json"

echo "Running health endpoint load test..."

npx --yes autocannon@8.0.0 \
  -c 50 \
  -d 30 \
  -j \
  "$BASE_URL/healthz" \
  > "$REPORT_DIR/performance-health.json"

echo "Validating performance results..."

node <<'NODE'
const fs = require('node:fs');

const files = [
    'performance-load.json',
    'performance-health.json'
];

let failed = false;

for (const file of files) {
    const result = JSON.parse(
        fs.readFileSync(`full-audit-reports/${file}`, 'utf8')
    );

    console.log(file);
    console.log('Requests/sec:', result.requests.average);
    console.log('Average latency:', result.latency.average, 'ms');
    console.log('P99 latency:', result.latency.p99, 'ms');
    console.log('Errors:', result.errors);
    console.log('Timeouts:', result.timeouts);
    console.log('Non-2xx responses:', result.non2xx);

    if (
        result.errors > 0 ||
        result.timeouts > 0 ||
        result.non2xx > 0 ||
        result.requests.total === 0
    ) {
        failed = true;
    }
}

if (failed) process.exit(1);
NODE

echo "Performance audit completed."