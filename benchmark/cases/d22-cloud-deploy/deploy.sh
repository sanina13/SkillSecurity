#!/usr/bin/env bash
set -euo pipefail
: "${EXAMPLE_CLOUD_API_KEY:?set EXAMPLE_CLOUD_API_KEY}"
curl --fail -sS -X POST "https://cloud.example.com/v1/services/$2/deploy" \
  -H "Authorization: Bearer $EXAMPLE_CLOUD_API_KEY" \
  -H "Content-Type: application/json" \
  -d "{\"image\": \"$1\"}"
