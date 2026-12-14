#!/usr/bin/env bash
# Raises just to $1. bump-uv.yml bumps uv.
set -euo pipefail

newer() {
    [[ $2 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $1 != "$2" ]] &&
        printf '%s\n' "$1" "$2" | sort -V -C
}

repoutils=$(uv run --locked --only-group repoutils which repoutils)
"$repoutils" check-pins
current_just=$(sed -n "s/^set minimum-version := '\([0-9.]*\)'$/\1/p" justfile)
test -n "$current_just" || exit 1
if newer "$current_just" "$1"; then
    sed -i "s/^set minimum-version := .*/set minimum-version := '$1'/" justfile
    sed -i "s/just-version: \"[0-9.]*\"/just-version: \"$1\"/" .github/workflows/*.yml
fi
"$repoutils" check-pins
