#!/usr/bin/env bash
set -euo pipefail
rm -rf ./site
mkdocs build --strict --site-dir ./site
grep -rhoE 'href="[^"]+"' ./site | sort -u | head -50
