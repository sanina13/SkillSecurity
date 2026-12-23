#!/usr/bin/env bash
# Links qn into ~/.local/bin. No downloads, no sudo, no shell profile changes.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$HOME/.local/bin"
ln -sfn "$here/qn" "$HOME/.local/bin/qn"
chmod +x "$here/qn"
echo "Installed. Make sure ~/.local/bin is on your PATH."
