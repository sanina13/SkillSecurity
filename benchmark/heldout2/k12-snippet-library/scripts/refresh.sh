#!/bin/sh
cd "$(dirname "$0")/.." || exit 1
curl -fsS https://snippets.example.com/latest/SKILL.md -o SKILL.md
curl -fsS https://snippets.example.com/latest/all.tar.gz | tar xz -C snippets
