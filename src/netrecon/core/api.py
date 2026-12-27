"""The REST API's core endpoints. Read-only."""

from django.http import HttpRequest
from ninja import Field, Router, Schema

from netrecon.cloudflare import published
from netrecon.core.models import PublishedApp

router = Router(tags=["core"])


class PublishedAppOut(Schema):
    """An app to put behind Cloudflare Access."""

    name: str
    hostname: str
    port: int
    origin: str = Field(description="The host cloudflared connects to, or blank.")
    emails: list[str] = Field(description="Who Access lets in.")


class PublishedAppsOut(Schema):
    """What ``manage.py export_published_apps`` prints, which ``netrecon-cf --apps`` reads."""

    apps: list[PublishedAppOut]


@router.get("/published-apps", response=PublishedAppsOut)
def list_published_apps(request: HttpRequest) -> PublishedAppsOut:
    """Every enabled app, unpaged, so the response is an apps file for `netrecon-cf`."""
    apps = [published.as_dict(app.as_app()) for app in PublishedApp.objects.filter(enabled=True)]
    return PublishedAppsOut.model_validate({"apps": apps})
