#!/usr/bin/env bash
set -euo pipefail

newer() {
    [[ $2 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $1 != "$2" ]] &&
        printf '%s\n' "$1" "$2" | sort -V -C
}

# The runner’s uv can no longer start after we raise the project minimum.
repoutils=$(uv run --locked --only-group repoutils which repoutils)
"$repoutils" check-pins
current_uv=$(sed -n 's/^required-version = ">=\([0-9.]*\)"$/\1/p' pyproject.toml)
current_just=$(sed -n "s/^set minimum-version := '\([0-9.]*\)'$/\1/p" justfile)
test -n "$current_uv" && test -n "$current_just" || exit 1
if newer "$current_uv" "$1"; then
    "$repoutils" dependabot-uv bump --version "$1"
fi
if newer "$current_just" "$2"; then
    sed -i "s/^set minimum-version := .*/set minimum-version := '$2'/" justfile
    sed -i "s/just-version: \"[0-9.]*\"/just-version: \"$2\"/" .github/workflows/*.yml
fi
"$repoutils" check-pins
