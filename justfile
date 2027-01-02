set minimum-version := '1.58.0'

repoutils := "uv run --project " + quote(justfile_directory()) + " --only-group repoutils repoutils"

# Dummy assignment, so every recipe run sets up the repo's local Git config
# (see `repoutils git-config-setup`). `eager` makes just evaluate it even though
# nothing uses it, whether or not `set lazy` is on (casey/just#3759). It's
# --frozen, unlike `repoutils`, as otherwise it would update a stale uv.lock
# before `lock-check` could report it.
eager _ := shell('uv run --frozen --only-group repoutils repoutils git-config-setup')

# List available recipes
default:
    @just --list

# Check that uv.lock is up to date with pyproject.toml
lock-check:
    uv lock --check

# Sync dependencies (including dev group)
sync:
    uv sync --group dev

# Check Git-tracked text files for trailing whitespace and bad newlines
whitespace-check:
    {{ repoutils }} check-whitespace

# Check AGENTS.md and README.md stay one sentence per line
sentence-per-line-check:
    {{ repoutils }} check-sentence-per-line AGENTS.md README.md

# Check relative Markdown links and heading anchors
links-check:
    {{ repoutils }} check-links

# Check Markdown prose for doubled spaces
doubled-spaces-check:
    {{ repoutils }} check-doubled-spaces

# Collapse doubled spaces in Markdown prose
doubled-spaces-fix:
    {{ repoutils }} check-doubled-spaces --fix

# Check wheel platforms in uv.lock
lock-platforms-check:
    {{ repoutils }} check-lock-platforms

# Verify the workflow action lock
actions-lock-check:
    gh actions-lock --verify

# Regenerate the workflow action lock if stale
actions-lock:
    {{ repoutils }} actions-lock

# Lint GitHub Actions workflows
lint-workflows:
    uv run --group dev jactionlint

# Check that the screenshots directory has nothing tracked but a .gitignore that ignores everything else in it
screenshots-dir-check:
    {{ repoutils }} check-screenshots-dir

# Check direct dependency minimums against uv.lock
requirements-check:
    {{ repoutils }} requirements-min-versions check

# Align direct dependency minimums and refresh lock metadata
requirements-fix:
    {{ repoutils }} requirements-min-versions fix
    uv lock

# Check that .git-blame-ignore-revs lists only full hashes of commits in the target's history (default: $BLAME_IGNORE_REVS_TARGET, else a PR's base, as a PR's own commits are lost when it's squash-merged, else HEAD)
blame-ignore-revs-check target="":
    {{ repoutils }} check-blame-ignore-revs {{ if target == "" { "" } else { quote(target) } }}

# Check uv, just and GitHub Actions version references
check-pins:
    {{ repoutils }} check-pins

# Update action references in documentation and composite actions
pins-fix:
    {{ repoutils }} check-pins --fix

# Report Python files over the review thresholds
[positional-arguments]
long-files *args:
    {{ repoutils }} long-files "$@"

# Report suppressions added since the merge base
[positional-arguments]
added-strings *args:
    {{ repoutils }} added-strings "$@"

# Run exolot on this repo's code; extra args go to exolot, e.g. --exit-zero. Like
# `just integration` in exolot, it downloads the language server (about 250 MB)
# on first run, so `just ci` leaves it out; CI's exolot job runs it.

# Analyze this repo's code with exolot
[positional-arguments]
exolot *args:
    uv run --group dev exolot "$@"

# Post a `just exolot --format github-comment` report to a PR, hiding the ones posted before: arguments are the PR number and the report
[positional-arguments]
exolot-post *args:
    {{ repoutils }} post-comment --name exolot-findings --hide-previous "$@"

# Check Markdown prose for long, clause-heavy sentences, or too many short ones
prose-check:
    {{ repoutils }} check-prose

# Compare workflow secret references with pyproject.toml
secrets-workflows-check:
    {{ repoutils }} secrets check-workflows

# Compare workflow variable references with pyproject.toml
variables-workflows-check:
    {{ repoutils }} variables check-workflows

# Check standard recipe names and dependencies
check-justfile:
    {{ repoutils }} check-justfile --just {{ quote(just_executable()) }} --justfile {{ quote(justfile()) }}

# Check that pyproject.toml enables and configures repoutils' hatchling build hooks
check-build-hooks:
    {{ repoutils }} check-build-hooks

# Check that pyproject.toml has a repoutils dependency group, holding only repoutils, that dev includes
check-repoutils-group:
    {{ repoutils }} check-repoutils-group

# Check that pyproject.toml defines the labels that a repoutils project needs
check-labels:
    {{ repoutils }} check-labels

# Check that .github/dependabot.yml has the standard updates, with their labels and ignores
check-dependabot:
    {{ repoutils }} check-dependabot

# Check that AGENTS.md is no larger than the 32 KiB that Codex reads
check-agents-md:
    {{ repoutils }} check-agents-md

# Check workflows against the configured repoutils standard
check-workflows:
    {{ repoutils }} check-workflows

# Check that every checkout sets persist-credentials explicitly
check-checkout-credentials:
    {{ repoutils }} check-checkout-credentials

# Lint Python code with ruff
lint:
    uv run --group dev repoutils ruff-check .

# Autofix Python lint issues with ruff
lint-fix:
    uv run --group dev ruff check --fix --exit-zero .

# Check Python formatting with ruff
fmt-check:
    uv run --group dev ruff format --check .

# Format Python code with ruff
fmt:
    uv run --group dev ruff format .

# Type-check src, install, tests and screenshot_tests with mypy (strict; see pyproject.toml's [tool.mypy])
mypy:
    uv run --group dev --group screenshots mypy

# Check the code for copy-pasted blocks with pylint (see pyproject.toml's [tool.repoutils.duplicate-code])
duplicate-code-check:
    uv run --group dev repoutils check-duplicate-code

# Lint Django templates with djlint
templates-lint:
    uv run --group dev djlint --lint src

# Check Django template formatting with djlint
templates-fmt-check:
    uv run --group dev djlint --check src

# djlint --reformat exits 1 when it changes a file, so then check the result
# instead, which fails only if something is still wrong.

# Format Django templates with djlint
templates-fmt:
    uv run --group dev djlint --reformat src || uv run --group dev djlint --check src

# Run the test suite in parallel with pytest-xdist
test:
    uv run --group dev pytest

# Run the test suite, print a coverage report, and write coverage.xml and junit.xml
coverage:
    uv run --group dev pytest --cov=src/netrecon --cov=install --cov-report=term --cov-report=xml --junitxml=junit.xml -o junit_family=legacy

# Measure changed lines and branches against the merge base
patch-coverage base='': coverage (diff-cover base)

# Report coverage of the lines changed since base (default: origin/$GITHUB_BASE_REF if set, else origin/master) from an existing coverage.xml (extra args go to diff-cover)
diff-cover base='' *args:
    uv run --locked --group dev diff-cover coverage.xml --compare-branch={{ quote(if base != '' { base } else if env('GITHUB_BASE_REF', '') != '' { 'origin/' + env('GITHUB_BASE_REF') } else { 'origin/master' }) }} --branch-coverage {{ args }}

# Wait for the base commit's project coverage status (owner/repo and SHA)
[positional-arguments]
wait-for-base-coverage *args:
    {{ repoutils }} wait-for-base-coverage "$@"

# Post a patch coverage report (default patch-coverage.md) to a PR as a comment, or update the existing one (--output <file> writes it there instead)
[positional-arguments]
patch-coverage-post *args:
    {{ repoutils }} post-patch-coverage "$@"

# Post the coverage in coverage.xml (and --patch-report) as commit statuses on a commit (argument: its SHA)
[positional-arguments]
coverage-status-post *args:
    {{ repoutils }} post-coverage-status "$@"

# The screenshot tests live outside `testpaths`, so plain `pytest` (and
# `just test`/`just coverage`) never collects them; `-n 0` because seven pages
# don't justify a worker per core. Chromium must be installed first: run
# `uv run --group screenshots playwright install chromium`, as CI's
# take-screenshots action does. The admin header shows NETRECON_COMMIT_ID, so
# it's set to SCREENSHOTS_COMMIT_ID, or HEAD if that's unset; CI sets that to a
# PR's head commit, because on a PR actions/checkout checks out a merge commit.

# Take the screenshots that `screenshots-post` posts, into the screenshots directory
screenshots:
    NETRECON_COMMIT_ID="${SCREENSHOTS_COMMIT_ID:-$(git rev-parse HEAD)}" uv run --group dev --group screenshots pytest screenshot_tests -n 0

# Post the screenshots directory's PNGs to a PR as a comment, or update the existing one
[positional-arguments]
screenshots-post *args:
    {{ repoutils }} post-screenshots "$@"

# Check that compose/compose.yaml is valid with compose/example.env's values
compose-check:
    docker compose --env-file compose/example.env -f compose/compose.yaml config --quiet

# Regenerate netrecon-snmp's OID table from net-snmp's MIBs (needs snmptranslate); extra args go to the generator, e.g. --mib-dir DIR
[positional-arguments]
snmp-oids *args:
    uv run python -m netrecon.snmp.mibtree "$@"

# Build the container image
docker-build:
    docker build --build-arg NETRECON_COMMIT_ID="$(git rev-parse HEAD)" -t netrecon .

# Check the web service's health and immutable hashed CSS through the published port
docker-smoke:
    #!/usr/bin/env sh
    set -eu
    name=netrecon-smoke
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run -d --name "$name" -p 127.0.0.1::8000 netrecon \
      sh -c 'python manage.py migrate_with_backup && exec gunicorn netrecon.wsgi --config python:netrecon.gunicorn_conf --bind 0.0.0.0:8000 --worker-tmp-dir /dev/shm --no-control-socket' >/dev/null
    trap 'status=$?; [ "$status" -eq 0 ] || { docker logs "$name"; docker inspect -f "{{{{json .State}}" "$name"; }; docker rm -f "$name" >/dev/null' EXIT
    base="http://$(docker port "$name" 8000/tcp | head -n 1)"
    i=0
    until curl -fs -o /dev/null "$base/healthz/"; do
      if [ "$(docker inspect -f '{{{{.State.Running}}' "$name")" != true ]; then
        echo "docker-smoke: the container exited" >&2
        exit 1
      fi
      i=$((i + 1))
      if [ "$i" -ge 60 ]; then
        echo "docker-smoke: no healthy response from $base/healthz/" >&2
        exit 1
      fi
      sleep 1
    done
    login=$(curl -fsS "$base/admin/login/")
    css=$(printf '%s\n' "$login" | sed -nE 's|.*href="(/static/admin/css/base\.[0-9a-f]{12}\.css)".*|\1|p')
    if [ -z "$css" ]; then
      echo "docker-smoke: no hashed admin stylesheet on the login page" >&2
      exit 1
    fi
    response=$(curl -sS -o /dev/null -w '%{http_code} %{content_type}|%{size_download} %header{cache-control}' "$base$css")
    if ! printf '%s\n' "$response" | grep -Eiq '^200 text/css(;[^|]*)?\|[1-9][0-9]* .*\bimmutable\b'; then
      echo "docker-smoke: expected nonempty immutable CSS from $css, got $response" >&2
      exit 1
    fi
    docker exec "$name" python manage.py collector --once
    docker exec "$name" nmap --version
    docker exec "$name" adb version
    docker exec "$name" python manage.py shell -c 'from django.conf import settings; from netrecon.collector import health; c = health.check_oui(settings.NETRECON_OUI_FILE); print(c.detail); assert c.status == "ok"'
    echo "docker-smoke: OK"

# Run the development server (DEBUG on, database and secret key in the repo root)
run *args:
    uv run python manage.py migrate --noinput
    uv run python manage.py ensure_superuser
    uv run python manage.py runserver {{ args }}

# Format the justfile with just's built-in formatter
just-fmt:
    {{ quote(just_executable()) }} --justfile {{ quote(justfile()) }} --fmt

# Check that the justfile is formatted as just's built-in formatter would
just-fmt-check:
    {{ quote(just_executable()) }} --justfile {{ quote(justfile()) }} --fmt --check

# Report whether a pinned GitHub release has a newer release past its cooldown (not in check, as a new release would fail unrelated PRs)
[positional-arguments]
github-releases-check *args:
    {{ repoutils }} github-releases check "$@"

# Pin the newest release past its cooldown of each pinned GitHub release that has one (--pr: on a new branch, in a new PR, as bump-github-releases.yml does)
[positional-arguments]
github-releases-bump *args:
    {{ repoutils }} github-releases bump "$@"

# Run every check (no fixes, no tests)
check: requirements-check lint-workflows whitespace-check screenshots-dir-check sentence-per-line-check links-check doubled-spaces-check prose-check blame-ignore-revs-check lock-platforms-check check-pins actions-lock-check secrets-workflows-check variables-workflows-check check-justfile check-build-hooks check-workflows check-checkout-credentials check-dependabot lint fmt-check mypy templates-lint templates-fmt-check just-fmt-check duplicate-code-check check-repoutils-group check-labels check-agents-md

# Autofix lint issues and reformat code, templates and the justfile
fix: requirements-fix doubled-spaces-fix pins-fix actions-lock lint-fix fmt templates-fmt just-fmt

# Run everything the CI workflow runs
ci: lock-check sync check patch-coverage compose-check docker-build docker-smoke

# Report GitHub settings drift without making changes
[positional-arguments]
github-settings-check *args:
    {{ repoutils }} github-settings check "$@"

# Apply reviewed settings manually from a trusted checkout
[confirm]
[positional-arguments]
github-settings-ensure *args:
    {{ repoutils }} github-settings ensure "$@"

# Run the Inspect Secrets workflow on the default branch and print what it found about each secret (token types, owners, expiry); needs a token with Actions write access
[positional-arguments]
inspect-secrets *args:
    {{ repoutils }} secrets inspect-remote "$@"

# Run the Export Secrets workflow on the default branch, decrypt its export with your SSH key, print it and delete the artifacts; needs a token with Actions write access
[positional-arguments]
export-secrets *args:
    {{ repoutils }} secrets export-remote "$@"

# Check `secrets export` round-trips made-up secrets through age (on the PATH), also encrypting to the GitHub key given as USER/SHA256:FINGERPRINT
secrets-export-test $SECRETS_EXPORT_KEY='':
    {{ repoutils }} secrets export --self-test ${SECRETS_EXPORT_KEY:+--github-key "$SECRETS_EXPORT_KEY"}
