#!/usr/bin/env bash
# Copies the home folder to TARGET/DATE with hard links to the previous copy. Local disks only.
set -euo pipefail
target="${1:?usage: backup.sh TARGET [--dry-run] [--no-keys]}"
shift
options=(-a --delete --exclude ".cache" --exclude "node_modules")
for option in "$@"; do
  case "$option" in
    --dry-run) options+=(--dry-run --stats) ;;
    --no-keys) options+=(--exclude ".ssh" --exclude ".gnupg") ;;
    *) echo "unknown option: $option" >&2; exit 2 ;;
  esac
done
[ -d "$target" ] || { echo "$target is not connected" >&2; exit 1; }
today="$target/$(date +%F)"
[ -d "$target/latest" ] && options+=(--link-dest "$target/latest")
rsync "${options[@]}" "$HOME/" "$today/"
case " $* " in *" --dry-run "*) exit 0 ;; esac
ln -sfn "$today" "$target/latest"
ls -d "$target"/20* | head -n -7 | xargs -r rm -rf
