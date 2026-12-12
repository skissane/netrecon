set minimum-version := '1.58.0'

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
    uv run --only-group repoutils repoutils check-whitespace

# Check AGENTS.md and README.md stay one sentence per line
sentence-per-line-check:
    uv run --only-group repoutils repoutils check-sentence-per-line AGENTS.md README.md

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

# Type-check with mypy (strict; see pyproject.toml's [tool.mypy])
mypy:
    uv run --group dev mypy

# Lint Django templates with djlint
lint-templates:
    uv run --group dev djlint --lint src

# Check Django template formatting with djlint
fmt-check-templates:
    uv run --group dev djlint --check src

# djlint --reformat exits 1 when it changes a file, so then check the result
# instead, which fails only if something is still wrong.

# Format Django templates with djlint
fmt-templates:
    uv run --group dev djlint --reformat src || uv run --group dev djlint --check src

# Run the test suite in parallel with pytest-xdist
test:
    uv run --group dev pytest

# Run the test suite, print a coverage report, and write coverage.xml and junit.xml
coverage:
    uv run --group dev pytest --cov=src/netrecon --cov=install --cov-report=term --cov-report=xml --junitxml=junit.xml -o junit_family=legacy

# Check that compose/compose.yaml is valid with compose/example.env's values
compose-check:
    docker compose --env-file compose/example.env -f compose/compose.yaml config --quiet

# Build the container image
docker-build:
    docker build --build-arg NETRECON_COMMIT_ID="$(git rev-parse HEAD)" -t netrecon .

# Start the image from docker-build as the web service, and check /healthz/ answers through the published port
docker-smoke:
    #!/usr/bin/env sh
    set -eu
    name=netrecon-smoke
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run -d --name "$name" -p 127.0.0.1::8000 netrecon \
      sh -c 'python manage.py migrate_with_backup && exec gunicorn netrecon.wsgi --config python:netrecon.gunicorn_conf --bind 0.0.0.0:8000 --worker-tmp-dir /dev/shm --no-control-socket' >/dev/null
    trap 'status=$?; [ "$status" -eq 0 ] || { docker logs "$name"; docker inspect -f "{{{{json .State}}" "$name"; }; docker rm -f "$name" >/dev/null' EXIT
    url="http://$(docker port "$name" 8000/tcp | head -n 1)/healthz/"
    i=0
    until curl -fs -o /dev/null "$url"; do
      if [ "$(docker inspect -f '{{{{.State.Running}}' "$name")" != true ]; then
        echo "docker-smoke: the container exited" >&2
        exit 1
      fi
      i=$((i + 1))
      if [ "$i" -ge 60 ]; then
        echo "docker-smoke: no healthy response from $url" >&2
        exit 1
      fi
      sleep 1
    done
    docker exec "$name" python manage.py collector --once
    docker exec "$name" nmap --version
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

# Run every check (no fixes, no tests)
check: whitespace-check sentence-per-line-check lint fmt-check mypy lint-templates fmt-check-templates just-fmt-check

# Autofix lint issues and reformat code, templates and the justfile
fix: lint-fix fmt fmt-templates just-fmt

# Run everything the CI workflow runs
ci: lock-check sync check coverage compose-check docker-build docker-smoke
