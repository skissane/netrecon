"""The REST API's core endpoints. Read-only."""

from django.http import HttpRequest
from ninja import Field, Router, Schema

from netrecon.cloudflare import published
from netrecon.core import published_apps

router = Router(tags=["core"])


class PublicHostnameOut(Schema):
    """One of netrecon's own public hostnames."""

    hostname: str
    port: int
    origin: str = Field(description="The host cloudflared connects to, or blank.")
    emails: list[str] = Field(description="Who Access lets in.")


class TokenPathOut(Schema):
    """A path of a published app that only its service tokens reach."""

    path: str
    aud: str = Field(description="The path's Access application's AUD tag, or blank.")
    tokens: list[str] = Field(description="The names of the service tokens that reach it.")


class PublishedAppOut(PublicHostnameOut):
    """An app to put behind Cloudflare Access."""

    name: str
    service_tokens: list[str] = Field(
        description="The names of the Access service tokens let in without a login to the whole hostname."
    )
    service_token_paths: list[TokenPathOut] = Field(description="The paths other service tokens are limited to.")
    aud: str = Field(description="The Access application's AUD tag the app trusts, or blank.")


class PublishedAppsOut(Schema):
    """What ``manage.py export_published_apps`` prints, which ``netrecon-cf --apps`` reads."""

    netrecon: list[PublicHostnameOut]
    apps: list[PublishedAppOut]


@router.get("/published-apps", response=PublishedAppsOut)
def list_published_apps(request: HttpRequest) -> PublishedAppsOut:
    """netrecon's public hostnames and every enabled app, unpaged, so the response is a file for `netrecon-cf`."""
    return PublishedAppsOut.model_validate(published.as_dict(published_apps.export()))
