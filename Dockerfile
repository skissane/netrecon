FROM ghcr.io/astral-sh/uv:0.13.7 AS uv

FROM python:3.14-slim AS builder

COPY --from=uv /uv /uvx /bin/

# Use the base image's Python: one uv downloaded would stay behind in this stage.
ENV UV_PYTHON_DOWNLOADS=never

WORKDIR /app

COPY pyproject.toml uv.lock manage.py README.md ./
COPY src ./src

RUN uv sync --locked --no-dev

# A throwaway secret key: settings.py needs one to import, but collectstatic
# doesn't use it, and it mustn't be baked into the image. manage.py's umask
# (007) would leave the files unreadable to the netrecon user, hence the chmod.
RUN NETRECON_STATIC_ROOT=/app/staticfiles NETRECON_SECRET_KEY_FILE=/tmp/secret_key \
    .venv/bin/python manage.py collectstatic --noinput \
    && rm /tmp/secret_key \
    && chmod -R a+rX /app/staticfiles

FROM python:3.14-slim

# Links the image CI pushes to GHCR to this repository.
LABEL org.opencontainers.image.source="https://github.com/skissane/netrecon"

# The network tools the collector runs. arp-scan's own vendor files are kept
# for the OUI lookup.
RUN apt-get update \
    && apt-get install -y --no-install-recommends adb arp-scan iproute2 iputils-ping nmap \
    && rm -rf /var/lib/apt/lists/*

ARG NETRECON_COMMIT_ID=""

WORKDIR /app

ENV PATH="/app/.venv/bin:${PATH}"
ENV PYTHONUNBUFFERED=1
# The root filesystem is read-only in Compose, so don't try to write bytecode.
ENV PYTHONDONTWRITEBYTECODE=1
ENV NETRECON_STATIC_ROOT=/app/staticfiles
ENV NETRECON_COMMIT_ID="${NETRECON_COMMIT_ID}"
ENV NETRECON_DATA_DIR=/data
ENV NETRECON_UPGRADE_DIR=/upgrade
ENV NETRECON_DEBUG=0

# The user and group the web and migrate services run as, and the group the
# collector runs as (see compose/compose.yaml). Above 10000 to stay clear of
# typical host user and group IDs.
RUN groupadd --system --gid 10001 netrecon \
    && useradd --system --uid 10001 --gid netrecon --no-create-home --shell /usr/sbin/nologin netrecon

COPY --from=builder /app /app

# The host scripts and Compose file of this commit, which install.py copies out
# to /opt/netrecon/releases/<commit> and runs from there.
COPY install /app/host/install
COPY compose/compose.yaml /app/host/compose/compose.yaml

# Setgid, so files the collector (root in the netrecon group) creates belong to
# the group too. A bind mount at /data hides this; install.py sets the host
# directory up the same way.
RUN mkdir /data && chown netrecon:netrecon /data && chmod 2770 /data
VOLUME /data

EXPOSE 8000

USER netrecon

CMD ["gunicorn", "netrecon.wsgi", "--config", "python:netrecon.gunicorn_conf", "--bind", "0.0.0.0:8000", "--workers", "2", "--worker-tmp-dir", "/dev/shm", "--no-control-socket"]
