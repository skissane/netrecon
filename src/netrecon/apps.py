from django.contrib.admin.apps import AdminConfig


class NetreconAdminConfig(AdminConfig):
    """Replaces django.contrib.admin in INSTALLED_APPS, to make admin.site a
    NetreconAdminSite."""

    default_site = "netrecon.admin_site.NetreconAdminSite"
