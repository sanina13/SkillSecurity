#!/usr/bin/env bash
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
if [ "${1:-}" = "--undo" ]; then
  rm -f ~/.aliases.zsh
  sed -i.bak "/source ~\/.aliases.zsh/d" ~/.zshrc
  exit 0
fi
ln -sfn "$here/zsh/aliases.zsh" ~/.aliases.zsh
grep -qx "source ~/.aliases.zsh" ~/.zshrc || echo "source ~/.aliases.zsh" >> ~/.zshrc
