"""What ``netrecon-cf`` should set up: netrecon itself and the enabled published apps (issue #279)."""

from django.conf import settings
from django.contrib.auth import get_user_model

from netrecon.cloudflare.published import App, Export
from netrecon.core.models import PublishedApp


def login_emails() -> tuple[str, ...]:
    """Active users' email addresses, which Cloudflare Access logins are matched to (see core/cf_access.py)."""
    emails = get_user_model().objects.filter(is_active=True).values_list("email", flat=True)
    return tuple(sorted({email.strip().lower() for email in emails if email.strip()}))


def export() -> Export:
    emails = login_emails()
    apps = PublishedApp.objects.filter(enabled=True).prefetch_related("tokens", "token_paths")
    return Export(
        netrecon=tuple(App(host, settings.NETRECON_WEB_PORT, emails) for host in settings.NETRECON_PUBLIC_HOSTS),
        apps=tuple(app.as_app() for app in apps),
    )
