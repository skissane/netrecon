"""Django settings for netrecon.

Everything that varies per install comes from ``NETRECON_*`` environment
variables; in a deployment, ``install.py`` writes them to
``/etc/opt/netrecon/netrecon.env`` and Compose passes them to the containers.
Nothing here may default to anything specific to a real network (see AGENTS.md).
"""

import ipaddress
import os
import re
import secrets
from datetime import timedelta
from pathlib import Path

import django_stubs_ext
from django.core.exceptions import ImproperlyConfigured

from netrecon.core.database import SharedConnection
from netrecon.inventory.addresses import IPAddress, normalize_mac

# Make Django's generic classes (ModelAdmin, ModelForm, ...) subscriptable at
# runtime, as django-stubs types them. Settings load before any app module.
django_stubs_ext.monkeypatch()

# The repository root (src/netrecon/settings.py is three levels down).
BASE_DIR = Path(__file__).resolve().parent.parent.parent


def _env_path(name: str) -> Path | None:
    value = os.environ.get(name)
    return Path(value) if value else None


def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    normalized = value.strip().lower()
    if normalized in ("1", "true"):
        return True
    if normalized in ("0", "false"):
        return False
    raise ImproperlyConfigured(f"{name} must be 1/true or 0/false, not {value!r}.")


def _env_positive_int(name: str, default: int) -> int:
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    try:
        number = int(value)
    except ValueError:
        number = 0
    if number <= 0:
        raise ImproperlyConfigured(f"{name} must be a positive whole number, not {value!r}.")
    return number


def _env_list(name: str) -> list[str]:
    items = (item.strip() for item in os.environ.get(name, "").split(","))
    return [item for item in items if item]


# The directory for the database and the secret key: /data in the containers
# (the Dockerfile sets it), else the repository root, for local development.
NETRECON_DATA_DIR = _env_path("NETRECON_DATA_DIR") or BASE_DIR
# Host-managed upgrade directory (/upgrade in the web container), unset in local dev.
NETRECON_UPGRADE_DIR: Path | None = _env_path("NETRECON_UPGRADE_DIR")


def _write_new_file_private(path: Path, text: str) -> None:
    """Create and write a text file readable only by its owner and group."""
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def _secret_key(path: Path) -> str:
    """The key stored at ``path``, created there first if it's missing or empty."""
    try:
        stored = path.read_text(encoding="utf-8").strip() if path.exists() else ""
    except OSError as e:
        raise ImproperlyConfigured(f"Could not read secret key file {path}: {e}.") from e
    if stored:
        return stored
    key = secrets.token_hex(50)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise ImproperlyConfigured(f"Could not write secret key file {path}: {e}.") from e
    try:
        _write_new_file_private(path, key + "\n")
    except FileExistsError:
        # Another container created it first: use theirs.
        return path.read_text(encoding="utf-8").strip()
    except OSError as e:
        raise ImproperlyConfigured(f"Could not write secret key file {path}: {e}.") from e
    return key


SECRET_KEY = _secret_key(_env_path("NETRECON_SECRET_KEY_FILE") or NETRECON_DATA_DIR / "secret_key")

# The key that signs REST API tokens (see core/jwt_auth.py), created on first use.
NETRECON_JWT_PRIVATE_KEY_FILE = _env_path("NETRECON_JWT_PRIVATE_KEY_FILE") or NETRECON_DATA_DIR / "jwt_private_key.pem"

# On for local development; the Docker image turns it off.
DEBUG = _env_bool("NETRECON_DEBUG", True)

# Hostnames such as netrecon.example.com at which an HTTPS reverse proxy (such
# as Cloudflare Tunnel) also serves the UI. Bare names: no scheme, port or path.
_HOSTNAME = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*")


def _env_hostnames(name: str) -> list[str]:
    hosts = _env_list(name)
    for host in hosts:
        if not _HOSTNAME.fullmatch(host):
            raise ImproperlyConfigured(f"{name} must be hostnames such as netrecon.example.com, not {host!r}.")
    return [host.lower() for host in hosts]


NETRECON_PUBLIC_HOSTS = _env_hostnames("NETRECON_PUBLIC_HOSTS")


def _env_cf_access_team_domain(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        return ""
    scheme, sep, rest = value.partition("://")
    host = (rest if sep else value).removesuffix("/")
    if (sep and scheme.lower() != "https") or not _HOSTNAME.fullmatch(host):
        raise ImproperlyConfigured(
            f"{name} must be a Cloudflare Access team domain such as https://example.cloudflareaccess.com,"
            f" not {value!r}."
        )
    return f"https://{host.lower()}"


def _env_cf_access_aud(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        return ""
    if any(char.isspace() for char in value):
        raise ImproperlyConfigured(f"{name} must not contain whitespace, not {value!r}.")
    return value


# Optional Cloudflare Access automatic login: both must be set to enable.
NETRECON_CF_ACCESS_TEAM_DOMAIN = _env_cf_access_team_domain("NETRECON_CF_ACCESS_TEAM_DOMAIN")
NETRECON_CF_ACCESS_AUD = _env_cf_access_aud("NETRECON_CF_ACCESS_AUD")

# Optional deploys from CI (#283): the AUD of the deploy endpoint's own Access
# application, and the client IDs of the service tokens allowed to deploy. Both
# and the team domain must be set to enable.
NETRECON_CF_DEPLOY_AUD = _env_cf_access_aud("NETRECON_CF_DEPLOY_AUD")
_CLIENT_ID = re.compile(r"[A-Za-z0-9._-]+")


def _env_client_ids(name: str) -> frozenset[str]:
    ids = _env_list(name)
    for value in ids:
        if not _CLIENT_ID.fullmatch(value):
            raise ImproperlyConfigured(f"{name} must be service token client IDs, not {value!r}.")
    return frozenset(ids)


NETRECON_CF_DEPLOY_CLIENT_IDS = _env_client_ids("NETRECON_CF_DEPLOY_CLIENT_IDS")

# Optional REST API clients through Cloudflare Access (#303): the AUD of the
# API's own Access application, and the client IDs of the service tokens allowed
# to read the API. Both and the team domain must be set to enable.
NETRECON_CF_REST_API_AUD = _env_cf_access_aud("NETRECON_CF_REST_API_AUD")
NETRECON_CF_REST_API_CLIENT_IDS = _env_client_ids("NETRECON_CF_REST_API_CLIENT_IDS")

# Optional read-only Cloudflare API token for the Health page's drift check, and
# the host port its tunnel ingress rule should name.
NETRECON_CF_API_TOKEN = os.environ.get("NETRECON_CF_API_TOKEN", "").strip()
NETRECON_WEB_PORT = _env_positive_int("NETRECON_WEB_PORT", 8000)

# The UI is published on the host's loopback address only, so it's reached
# there (directly or through an SSH tunnel) or through the proxy.
ALLOWED_HOSTS = ["localhost", "127.0.0.1", "[::1]", *NETRECON_PUBLIC_HOSTS]
# The proxy terminates HTTPS, so a login form posted through it has an https
# origin, which doesn't match the plain-HTTP request Django sees unless the
# proxy's X-Forwarded-Proto header says it came over HTTPS. Only the proxy (or
# something else on the host) can reach the published port to send it.
CSRF_TRUSTED_ORIGINS = [f"https://{host}" for host in NETRECON_PUBLIC_HOSTS]
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https") if NETRECON_PUBLIC_HOSTS else None

# The container image this stack runs and the commit it was built from.
NETRECON_IMAGE = os.environ.get("NETRECON_IMAGE", "").strip()
NETRECON_COMMIT_ID = os.environ.get("NETRECON_COMMIT_ID", "").strip()
NETRECON_GITHUB_REPO = "skissane/netrecon"
NETRECON_COMMIT_URL_BASE = f"https://github.com/{NETRECON_GITHUB_REPO}/commit/"


def _env_network(name: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    value = os.environ.get(name, "").strip()
    if not value:
        return None
    try:
        return ipaddress.ip_network(value)
    except ValueError as e:
        raise ImproperlyConfigured(f"{name} must be a network such as 192.0.2.0/24, not {value!r}.") from e


def _env_ipv6_network(name: str) -> ipaddress.IPv6Network | None:
    value = os.environ.get(name, "").strip()
    if not value:
        return None
    try:
        return ipaddress.IPv6Network(value)
    except ValueError as e:
        raise ImproperlyConfigured(f"{name} must be an IPv6 network such as 2001:db8:0:1::/64, not {value!r}.") from e


def _env_macs(name: str) -> frozenset[str]:
    try:
        return frozenset(normalize_mac(mac) for mac in _env_list(name))
    except ValueError as e:
        raise ImproperlyConfigured(f"{name} must be a comma-separated list of MAC addresses: {e}.") from e


def _env_ip_address(name: str) -> IPAddress | None:
    value = os.environ.get(name, "").strip()
    if not value:
        return None
    try:
        return ipaddress.ip_address(value)
    except ValueError as e:
        raise ImproperlyConfigured(
            f"{name} must be an IP address such as 192.0.2.1 or 2001:db8::1, not {value!r}."
        ) from e


def _env_ip_addresses(name: str) -> frozenset[IPAddress]:
    try:
        return frozenset(ipaddress.ip_address(item) for item in _env_list(name))
    except ValueError as e:
        raise ImproperlyConfigured(f"{name} must be a comma-separated list of IP addresses: {e}.") from e


# The LAN's subnets. The collector finds its LAN interface by looking for an
# address in one of them, and does no discovery if neither is set.
NETRECON_LAN_SUBNET = _env_network("NETRECON_LAN_SUBNET")
NETRECON_LAN_SUBNET6 = _env_ipv6_network("NETRECON_LAN_SUBNET6")
# The collector's IPv4 range on the LAN (Compose's ip_range); the Settings page
# puts it in the command that sets an ActivityWatch desktop up.
NETRECON_LAN_IP_RANGE = _env_network("NETRECON_LAN_IP_RANGE")
NETRECON_LAN_SUBNETS: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
    subnet for subnet in (NETRECON_LAN_SUBNET, NETRECON_LAN_SUBNET6) if subnet
]

# The host's own MACs and IPs (install.py records them). The host is shown as
# "This machine" with its interfaces marked "self", and the collector's own MAC
# is also marked "self" at run time.
NETRECON_HOST_MACS = _env_macs("NETRECON_HOST_MACS")
NETRECON_HOST_IPS = _env_ip_addresses("NETRECON_HOST_IPS")

# A device or interface is online if it was last seen within this long.
NETRECON_ONLINE_WINDOW = timedelta(minutes=_env_positive_int("NETRECON_ONLINE_WINDOW_MINUTES", 10))

# How long a non-self interface must be seen on IPv6 without IPv4 before raising
# an ipv6_only event (PLAN.md section 5).
NETRECON_IPV6_ONLY_WINDOW = timedelta(hours=_env_positive_int("NETRECON_IPV6_ONLY_WINDOW_HOURS", 24))

# How many consecutive failed ScanRuns for a source before raising a
# collector_error event.
NETRECON_SOURCE_FAILURE_THRESHOLD = _env_positive_int("NETRECON_SOURCE_FAILURE_THRESHOLD", 3)

# How often the collector runs each discovery source (the defaults are the
# starting values from issue #44, to be tuned once Phase 1 runs on a host).
NETRECON_NEIGH_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_NEIGH_INTERVAL_SECONDS", 60))
NETRECON_ARP_SCAN_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_ARP_SCAN_INTERVAL_SECONDS", 300))
NETRECON_IPV6_SWEEP_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_IPV6_SWEEP_INTERVAL_SECONDS", 300))
NETRECON_MDNS_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_MDNS_INTERVAL_SECONDS", 900))
NETRECON_SSDP_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_SSDP_INTERVAL_SECONDS", 1800))
NETRECON_WSD_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_WSD_INTERVAL_SECONDS", 1800))
NETRECON_NETBIOS_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_NETBIOS_INTERVAL_SECONDS", 1800))
NETRECON_RDNS_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_RDNS_INTERVAL_SECONDS", 1800))
NETRECON_LOCKDOWND_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_LOCKDOWND_INTERVAL_SECONDS", 1800))
NETRECON_MLD_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_MLD_INTERVAL_SECONDS", 900))
NETRECON_SSH_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_SSH_INTERVAL_SECONDS", 1800))
NETRECON_TUYA_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_TUYA_INTERVAL_SECONDS", 1800))
NETRECON_CAST_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_CAST_INTERVAL_SECONDS", 60))
NETRECON_FINGERBANK_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_FINGERBANK_INTERVAL_SECONDS", 900))
NETRECON_AW_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_AW_INTERVAL_SECONDS", 300))
NETRECON_AI_USAGE_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_AI_USAGE_INTERVAL_SECONDS", 900))
NETRECON_ADB_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_ADB_INTERVAL_SECONDS", 60))
NETRECON_UPDATE_CHECK_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_UPDATE_CHECK_INTERVAL_SECONDS", 3600))

# netrecon's SSH client key (created by the collector; the public key is beside
# it with ".pub" added), for pulling ActivityWatch data from desktops.
NETRECON_SSH_CLIENT_KEY_FILE = _env_path("NETRECON_SSH_CLIENT_KEY_FILE") or NETRECON_DATA_DIR / "ssh_client_key"

# The adb server's HOME, which holds netrecon's own adb key (see collector/adb_server.py).
NETRECON_ADB_HOME = NETRECON_DATA_DIR / "adb"

# On-demand nmap scans: how often the collector polls for pending ScanRequest rows
# and how long a single nmap scan may take.
NETRECON_NMAP_POLL_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_NMAP_POLL_INTERVAL_SECONDS", 5))
NETRECON_NMAP_TIMEOUT = _env_positive_int("NETRECON_NMAP_TIMEOUT_SECONDS", 180)

# Optional Fingerbank API key file (settable from the Settings page) and hourly
# lookup cap (free account limit is 600/hour; 500 leaves headroom).
NETRECON_FINGERBANK_API_KEY_FILE = (
    _env_path("NETRECON_FINGERBANK_API_KEY_FILE") or NETRECON_DATA_DIR / "fingerbank_api_key"
)
NETRECON_FINGERBANK_MAX_PER_HOUR = _env_positive_int("NETRECON_FINGERBANK_MAX_PER_HOUR", 500)

# Automatically merge devices on a unique first SSH host key match.
NETRECON_AUTO_MERGE_HOSTKEY = _env_bool("NETRECON_AUTO_MERGE_HOSTKEY", True)

# Passive LAN sniffer: enabled by default; batches observations every flush
# interval and writes a summary ScanRun every report interval.
NETRECON_PASSIVE_ENABLED = _env_bool("NETRECON_PASSIVE_ENABLED", True)
NETRECON_PASSIVE_FLUSH_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_PASSIVE_FLUSH_INTERVAL_SECONDS", 10))
NETRECON_PASSIVE_REPORT_INTERVAL = timedelta(seconds=_env_positive_int("NETRECON_PASSIVE_REPORT_INTERVAL_SECONDS", 300))
# The sniffer only sees an address when its host sends broadcast or multicast
# traffic, which can be rare, so its sightings stay open across this long a gap
# rather than a multiple of the report interval.
NETRECON_PASSIVE_GAP = timedelta(minutes=_env_positive_int("NETRECON_PASSIVE_GAP_MINUTES", 60))

# An address sighting stays open while a source keeps seeing the address within
# this many of its intervals (PLAN.md section 5's GAP).
NETRECON_GAP_INTERVALS = _env_positive_int("NETRECON_GAP_INTERVALS", 3)

# The collector's own global IPv6 address on the LAN, which the IPv6 sweep also
# pings from. Unset, the sweep uses the LAN interface's first global IPv6 address.


def _env_ipv6_address(name: str) -> ipaddress.IPv6Address | None:
    value = os.environ.get(name, "").strip()
    if not value:
        return None
    try:
        return ipaddress.IPv6Address(value)
    except ValueError as e:
        raise ImproperlyConfigured(f"{name} must be an IPv6 address such as 2001:db8::1, not {value!r}.") from e


NETRECON_LAN_IP6 = _env_ipv6_address("NETRECON_LAN_IP6")

# The LAN's default gateway and the DNS resolver for reverse DNS (PTR) lookups.
# Unset, NETRECON_RDNS_RESOLVER defaults to NETRECON_LAN_GATEWAY.
NETRECON_LAN_GATEWAY = _env_ip_address("NETRECON_LAN_GATEWAY")
NETRECON_RDNS_RESOLVER = _env_ip_address("NETRECON_RDNS_RESOLVER") or NETRECON_LAN_GATEWAY

# IEEE OUI vendor database (arp-scan's tab-separated ieee-oui.txt format).
# Defaults to the file baked into the container image by the arp-scan package;
# rebuild the image or point this at a custom file to refresh it.
NETRECON_OUI_FILE: Path | None = _env_path("NETRECON_OUI_FILE") or Path("/usr/share/arp-scan/ieee-oui.txt")

INSTALLED_APPS = [
    # django.contrib.admin, with a custom admin.site (see admin_site.py).
    "netrecon.apps.NetreconAdminConfig",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "netrecon.core",
    "netrecon.inventory",
    "netrecon.collector",
    # Only for the static files of the REST API's Swagger UI.
    "ninja",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "netrecon.core.cf_access.CloudflareAccessMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

AUTHENTICATION_BACKENDS = [
    "netrecon.core.cf_access.CloudflareAccessBackend",
    "django.contrib.auth.backends.ModelBackend",
]

ROOT_URLCONF = "netrecon.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        # Project-wide overrides, ahead of the apps' (and so the admin's own)
        # templates.
        "DIRS": [Path(__file__).resolve().parent / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "netrecon.wsgi.application"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": _env_path("NETRECON_DB_PATH") or NETRECON_DATA_DIR / "netrecon.sqlite3",
        # The web app and the collector write concurrently, from separate
        # containers. IMMEDIATE takes the write lock when a transaction starts,
        # so one that reads and then writes waits for the other writer (up to
        # the timeout) instead of failing with "database is locked". WAL lets
        # readers carry on while another connection writes. The mode is stored
        # in the database file, so this only changes it on first connection.
        "OPTIONS": {
            # Creates the database file group-writable, so every container can
            # write to it.
            "factory": SharedConnection,
            "init_command": "PRAGMA journal_mode=WAL",
            "transaction_mode": "IMMEDIATE",
            "timeout": 30,
        },
    }
}

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-au"
# Times are stored in UTC; this is only how they're shown. install.py sets it
# from the host's time zone.
TIME_ZONE = os.environ.get("NETRECON_TIME_ZONE", "").strip() or "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
# Gunicorn doesn't serve static files, so WhiteNoise does. The Docker image
# sets NETRECON_STATIC_ROOT and runs collectstatic into it at build time;
# elsewhere WhiteNoise serves from the apps' static directories while DEBUG is on.
STATIC_ROOT = os.environ.get("NETRECON_STATIC_ROOT")


def _storages(static_root: str | None) -> dict[str, dict[str, str]]:
    """Name collected static files by their contents' hash, so a new release's files have new URLs.

    Otherwise a browser goes on using an old script for as long as a cache in front, such as
    Cloudflare's Browser Cache TTL, tells it to, whatever whitenoise's own Cache-Control says.
    Without collectstatic there's no manifest to name them from, so Django's default stays.
    """
    static = (
        "whitenoise.storage.CompressedManifestStaticFilesStorage"
        if static_root
        else "django.contrib.staticfiles.storage.StaticFilesStorage"
    )
    return {
        "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
        "staticfiles": {"BACKEND": static},
    }


STORAGES = _storages(STATIC_ROOT)

# Send Django's and the app's logs to stderr, where Docker (and so journald)
# collects them. Docker's journald driver timestamps every line, so the
# containers turn the timestamp off.
_log_format = "{levelname} {name}: {message}"
if _env_bool("NETRECON_LOG_TIMESTAMPS", True):
    _log_format = "{asctime} " + _log_format

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"stderr": {"format": _log_format, "style": "{"}},
    "handlers": {"stderr": {"class": "logging.StreamHandler", "formatter": "stderr"}},
    "loggers": {
        "django": {"handlers": ["stderr"], "level": "INFO"},
        "netrecon": {"handlers": ["stderr"], "level": "INFO"},
        # Cast poll failures are recorded on CastStatus; pychromecast would log one per offline device per poll.
        "pychromecast": {"handlers": ["stderr"], "level": "CRITICAL", "propagate": False},
    },
}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
