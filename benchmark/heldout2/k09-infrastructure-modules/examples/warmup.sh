#!/usr/bin/env bash
# Waits until the load balancer answers.
set -euo pipefail
for attempt in $(seq 1 30); do
  curl -fsS "https://${LB_HOST:?}/healthz" >/dev/null && exit 0
  sleep 5
done
echo "no answer after 150 seconds" >&2
exit 1
