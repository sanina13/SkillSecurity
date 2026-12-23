#!/usr/bin/env bash
set -euo pipefail
src="${1:?usage: build.sh CHAPTERS}"
out="./book-build"
rm -rf "$out"
mkdir -p "$out"
pandoc "$src"/*.md --toc -o "$out/book.epub"
pandoc "$src"/*.md --toc -o "$out/book.pdf"
find "$out" -name "*.tmp" -delete
ls -lh "$out"
