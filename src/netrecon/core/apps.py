from django.apps import AppConfig


class CoreConfig(AppConfig):
    """Shared pieces that belong to no one feature: the health check and
    management commands such as ensure_superuser."""

    name = "netrecon.core"
