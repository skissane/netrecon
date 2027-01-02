"""The admin's Settings page, showing the settings this install runs with and
letting superusers manage the optional Fingerbank API key and what CI's
deploys do."""

import shlex
from collections.abc import Iterable
from datetime import timedelta

from django.conf import settings
from django.contrib import admin, messages
from django.contrib.auth import BACKEND_SESSION_KEY
from django.core.exceptions import PermissionDenied
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.template.response import TemplateResponse
from django.utils import timezone
from django.views.decorators.http import require_POST

from netrecon.collector import adb_server, sshkey
from netrecon.collector.sources import fingerbank
from netrecon.core import cf_access, version
from netrecon.core.models import DeploySettings

PASSWORD_BACKEND_PATH = "django.contrib.auth.backends.ModelBackend"


def _show(value: object) -> str:
    """A setting's value as text: lists comma-separated, durations in seconds, unset as empty."""
    match value:
        case None:
            return ""
        case bool():
            return "1" if value else "0"
        case timedelta():
            return str(int(value.total_seconds()))
        case str():
            return value
        case tuple() | list() | set() | frozenset():
            items: Iterable[object] = sorted(value, key=str) if isinstance(value, (set, frozenset)) else value
            return ", ".join(_show(item) for item in items)
        case _:
            return str(value)


def settings_rows() -> list[tuple[str, str]]:
    """Each setting's name and value. The environment variables' names where they set it directly
    (durations in the units their variables take), Django's where it's derived from them."""
    database = settings.DATABASES["default"]["NAME"]
    return [
        ("NETRECON_IMAGE", settings.NETRECON_IMAGE),
        ("NETRECON_COMMIT_ID", settings.NETRECON_COMMIT_ID),
        ("NETRECON_DEBUG", _show(settings.DEBUG)),
        ("NETRECON_TIME_ZONE", settings.TIME_ZONE),
        ("NETRECON_DATA_DIR", _show(settings.NETRECON_DATA_DIR)),
        ("NETRECON_UPGRADE_DIR", _show(settings.NETRECON_UPGRADE_DIR)),
        ("NETRECON_DB_PATH", _show(database)),
        ("NETRECON_PUBLIC_HOSTS", _show(settings.NETRECON_PUBLIC_HOSTS)),
        ("NETRECON_CF_ACCESS_TEAM_DOMAIN", _show(settings.NETRECON_CF_ACCESS_TEAM_DOMAIN)),
        ("NETRECON_CF_ACCESS_AUD", _show(settings.NETRECON_CF_ACCESS_AUD)),
        ("NETRECON_CF_API_TOKEN", "set" if settings.NETRECON_CF_API_TOKEN else ""),
        ("NETRECON_CF_DEPLOY_AUD", _show(settings.NETRECON_CF_DEPLOY_AUD)),
        ("NETRECON_CF_DEPLOY_CLIENT_IDS", _show(settings.NETRECON_CF_DEPLOY_CLIENT_IDS)),
        ("NETRECON_CF_REST_API_AUD", _show(settings.NETRECON_CF_REST_API_AUD)),
        ("NETRECON_CF_REST_API_CLIENT_IDS", _show(settings.NETRECON_CF_REST_API_CLIENT_IDS)),
        ("NETRECON_WEB_PORT", _show(settings.NETRECON_WEB_PORT)),
        ("ALLOWED_HOSTS", _show(settings.ALLOWED_HOSTS)),
        ("CSRF_TRUSTED_ORIGINS", _show(settings.CSRF_TRUSTED_ORIGINS)),
        ("SECURE_PROXY_SSL_HEADER", _show(settings.SECURE_PROXY_SSL_HEADER)),
        ("NETRECON_LAN_SUBNET, NETRECON_LAN_SUBNET6", _show(settings.NETRECON_LAN_SUBNETS)),
        ("NETRECON_LAN_GATEWAY", _show(settings.NETRECON_LAN_GATEWAY)),
        ("NETRECON_LAN_IP6", _show(settings.NETRECON_LAN_IP6)),
        ("NETRECON_LAN_IP_RANGE", _show(settings.NETRECON_LAN_IP_RANGE)),
        ("NETRECON_RDNS_RESOLVER", _show(settings.NETRECON_RDNS_RESOLVER)),
        ("NETRECON_HOST_MACS", _show(settings.NETRECON_HOST_MACS)),
        ("NETRECON_HOST_IPS", _show(settings.NETRECON_HOST_IPS)),
        ("NETRECON_ONLINE_WINDOW_MINUTES", str(int(settings.NETRECON_ONLINE_WINDOW.total_seconds()) // 60)),
        ("NETRECON_NEIGH_INTERVAL_SECONDS", _show(settings.NETRECON_NEIGH_INTERVAL)),
        ("NETRECON_ARP_SCAN_INTERVAL_SECONDS", _show(settings.NETRECON_ARP_SCAN_INTERVAL)),
        ("NETRECON_IPV6_SWEEP_INTERVAL_SECONDS", _show(settings.NETRECON_IPV6_SWEEP_INTERVAL)),
        ("NETRECON_MDNS_INTERVAL_SECONDS", _show(settings.NETRECON_MDNS_INTERVAL)),
        ("NETRECON_SSDP_INTERVAL_SECONDS", _show(settings.NETRECON_SSDP_INTERVAL)),
        ("NETRECON_WSD_INTERVAL_SECONDS", _show(settings.NETRECON_WSD_INTERVAL)),
        ("NETRECON_NETBIOS_INTERVAL_SECONDS", _show(settings.NETRECON_NETBIOS_INTERVAL)),
        ("NETRECON_RDNS_INTERVAL_SECONDS", _show(settings.NETRECON_RDNS_INTERVAL)),
        ("NETRECON_LOCKDOWND_INTERVAL_SECONDS", _show(settings.NETRECON_LOCKDOWND_INTERVAL)),
        ("NETRECON_MLD_INTERVAL_SECONDS", _show(settings.NETRECON_MLD_INTERVAL)),
        ("NETRECON_SSH_INTERVAL_SECONDS", _show(settings.NETRECON_SSH_INTERVAL)),
        ("NETRECON_TUYA_INTERVAL_SECONDS", _show(settings.NETRECON_TUYA_INTERVAL)),
        ("NETRECON_FINGERBANK_INTERVAL_SECONDS", _show(settings.NETRECON_FINGERBANK_INTERVAL)),
        ("NETRECON_AW_INTERVAL_SECONDS", _show(settings.NETRECON_AW_INTERVAL)),
        ("NETRECON_AI_USAGE_INTERVAL_SECONDS", _show(settings.NETRECON_AI_USAGE_INTERVAL)),
        ("NETRECON_ADB_INTERVAL_SECONDS", _show(settings.NETRECON_ADB_INTERVAL)),
        ("NETRECON_UPDATE_CHECK_INTERVAL_SECONDS", _show(settings.NETRECON_UPDATE_CHECK_INTERVAL)),
        ("NETRECON_SSH_CLIENT_KEY_FILE", _show(settings.NETRECON_SSH_CLIENT_KEY_FILE)),
        ("NETRECON_JWT_PRIVATE_KEY_FILE", _show(settings.NETRECON_JWT_PRIVATE_KEY_FILE)),
        ("NETRECON_FINGERBANK_API_KEY_FILE", _show(settings.NETRECON_FINGERBANK_API_KEY_FILE)),
        ("NETRECON_FINGERBANK_MAX_PER_HOUR", _show(settings.NETRECON_FINGERBANK_MAX_PER_HOUR)),
        ("NETRECON_AUTO_MERGE_HOSTKEY", _show(settings.NETRECON_AUTO_MERGE_HOSTKEY)),
        ("NETRECON_PASSIVE_ENABLED", _show(settings.NETRECON_PASSIVE_ENABLED)),
        ("NETRECON_PASSIVE_FLUSH_INTERVAL_SECONDS", _show(settings.NETRECON_PASSIVE_FLUSH_INTERVAL)),
        ("NETRECON_PASSIVE_REPORT_INTERVAL_SECONDS", _show(settings.NETRECON_PASSIVE_REPORT_INTERVAL)),
        ("NETRECON_PASSIVE_GAP_MINUTES", str(int(settings.NETRECON_PASSIVE_GAP.total_seconds()) // 60)),
        ("NETRECON_GAP_INTERVALS", _show(settings.NETRECON_GAP_INTERVALS)),
        ("NETRECON_IPV6_ONLY_WINDOW_HOURS", str(int(settings.NETRECON_IPV6_ONLY_WINDOW.total_seconds()) // 3600)),
        ("NETRECON_SOURCE_FAILURE_THRESHOLD", _show(settings.NETRECON_SOURCE_FAILURE_THRESHOLD)),
        ("NETRECON_OUI_FILE", _show(settings.NETRECON_OUI_FILE)),
    ]


def _login_method(request: HttpRequest) -> str:
    """Human-readable label for the authentication backend stored in the session."""
    backend = request.session.get(BACKEND_SESSION_KEY, "")
    if backend == cf_access.BACKEND_PATH:
        return "Cloudflare Access"
    if backend == PASSWORD_BACKEND_PATH:
        return "Password"
    if not backend:
        return "Unknown"
    return str(backend)


def aw_setup_command(public_key: str) -> str:
    """The command that sets an ActivityWatch desktop up (``install/aw_setup.py``), with USER to fill in."""
    args = ["sudo", "python3", "aw_setup.py", "--user", "USER", "--key", public_key]
    sources = sshkey.collector_sources()
    if sources:
        args += ["--from", ",".join(sources)]
    return shlex.join(args)


def ai_usage_setup_command(public_key: str) -> str:
    """The command that sets another machine up for AI usage polling (``install/ai_usage_setup.py``), run as the user.

    On netrecon's own host, ``python3 /opt/netrecon/current/install/ai_usage_setup.py`` needs no arguments."""
    args = ["python3", "install/ai_usage_setup.py", "--key", public_key]
    sources = sshkey.collector_sources()
    if sources:
        args += ["--from", ",".join(sources)]
    return shlex.join(args)


def settings_page(request: HttpRequest) -> HttpResponse:
    fingerbank_key_status = "Not set"
    fingerbank_key_set = False
    fingerbank_key_error = ""
    try:
        key = fingerbank.read_api_key(settings.NETRECON_FINGERBANK_API_KEY_FILE)
    except OSError as error:
        fingerbank_key_error = str(error)
    else:
        if key is not None:
            fingerbank_key_set = True
            fingerbank_key_status = f"Set ({fingerbank.mask_api_key(key)})"

    ssh_key_error = ""
    try:
        ssh_public_key = sshkey.read_public_key(settings.NETRECON_SSH_CLIENT_KEY_FILE)
    except OSError as error:
        ssh_public_key = None
        ssh_key_error = str(error)

    adb_key_error = ""
    try:
        adb_key_fingerprint = adb_server.key_fingerprint(settings.NETRECON_ADB_HOME)
    except (OSError, ValueError) as error:
        adb_key_fingerprint = None
        adb_key_error = str(error)

    raw_token = request.headers.get(cf_access.HEADER_NAME, "").strip()
    token_info = cf_access.inspect_token(raw_token) if raw_token else None
    cf_jwks_url = (
        cf_access.jwks_url(settings.NETRECON_CF_ACCESS_TEAM_DOMAIN) if settings.NETRECON_CF_ACCESS_TEAM_DOMAIN else ""
    )
    cf_identity_url = cf_access.IDENTITY_URL if token_info is not None else ""

    running_sha = version.running_sha()
    context = {
        **admin.site.each_context(request),
        "title": "Settings",
        "running_sha": running_sha,
        "running_sha_short": version.short_sha(running_sha),
        "running_sha_url": version.commit_url(running_sha),
        "session_username": request.user.get_username(),
        "session_email": getattr(request.user, "email", ""),
        "session_login_method": _login_method(request),
        "token_info": token_info,
        "cf_jwks_url": cf_jwks_url,
        "cf_identity_url": cf_identity_url,
        "rows": settings_rows(),
        # How this request reached Django, to check a proxy's Host and X-Forwarded-Proto headers.
        "request_url": request.build_absolute_uri("/"),
        "fingerbank_key_status": fingerbank_key_status,
        "fingerbank_key_set": fingerbank_key_set,
        "fingerbank_key_error": fingerbank_key_error,
        "can_edit_fingerbank_key": request.user.is_superuser,
        "ssh_public_key": ssh_public_key,
        "ssh_key_error": ssh_key_error,
        "adb_key_fingerprint": adb_key_fingerprint,
        "adb_key_error": adb_key_error,
        "aw_setup_command": aw_setup_command(ssh_public_key) if ssh_public_key else "",
        "ai_usage_setup_command": ai_usage_setup_command(ssh_public_key) if ssh_public_key else "",
        "cf_api_token_set": bool(settings.NETRECON_CF_API_TOKEN),
        "deploy_settings": DeploySettings.objects.filter(pk=1).first(),
        "deploy_mode": DeploySettings.current_mode(),
        "deploy_modes": DeploySettings.Mode.choices,
        "deploy_enabled": cf_access.deploy_is_enabled(),
        "can_edit_deploy_mode": request.user.is_superuser,
    }
    return TemplateResponse(request, "admin/settings.html", context)


@require_POST
def set_fingerbank_api_key(request: HttpRequest) -> HttpResponse:
    if not request.user.is_superuser:
        raise PermissionDenied
    action = request.POST.get("action", "save")
    key_file = settings.NETRECON_FINGERBANK_API_KEY_FILE
    if action == "remove":
        try:
            fingerbank.delete_api_key(key_file)
        except OSError as error:
            messages.error(request, f"Could not remove Fingerbank API key: {error}")
        else:
            messages.success(request, "Fingerbank API key removed.")
    else:
        raw_key = request.POST.get("api_key", "")
        try:
            fingerbank.write_api_key(key_file, raw_key)
        except ValueError as error:
            messages.error(request, str(error))
        except OSError as error:
            messages.error(request, f"Could not save Fingerbank API key: {error}")
        else:
            messages.success(request, "Fingerbank API key saved.")
    return redirect("settings")


@require_POST
def set_deploy_mode(request: HttpRequest) -> HttpResponse:
    if not request.user.is_superuser:
        raise PermissionDenied
    mode = request.POST.get("mode", "")
    if mode not in DeploySettings.Mode.values:
        messages.error(request, f"unknown deploy mode: {mode}")
        return redirect("settings")
    DeploySettings.objects.update_or_create(
        pk=1, defaults={"mode": mode, "updated_at": timezone.now(), "updated_by": request.user.get_username()}
    )
    messages.success(request, f"deploy mode: {DeploySettings.Mode(mode).label.lower()}")
    return redirect("settings")
