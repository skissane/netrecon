"""The REST API's core endpoints. Read-only."""

from datetime import date, time

from django.http import HttpRequest
from django.shortcuts import get_object_or_404
from ninja import Field, Query, Router, Schema

from netrecon.api.pagination import Page, PageParams, paginate
from netrecon.cloudflare import published
from netrecon.core import models, published_apps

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


class JurisdictionOut(Schema):
    id: int
    code: str
    name: str


@router.get("/jurisdictions", response=Page[JurisdictionOut])
def list_jurisdictions(request: HttpRequest, page: Query[PageParams], code: str | None = None) -> Page[JurisdictionOut]:
    return paginate(models.Jurisdiction.objects.all(), page, JurisdictionOut, code=code)


@router.get("/jurisdictions/{jurisdiction_id}", response=JurisdictionOut)
def get_jurisdiction(request: HttpRequest, jurisdiction_id: int) -> JurisdictionOut:
    return JurisdictionOut.model_validate(get_object_or_404(models.Jurisdiction.objects.all(), pk=jurisdiction_id))


class SchoolOut(Schema):
    id: int
    name: str
    jurisdiction_id: int
    time_zone: str
    start_time: time
    end_time: time


@router.get("/schools", response=Page[SchoolOut])
def list_schools(request: HttpRequest, page: Query[PageParams], jurisdiction_id: int | None = None) -> Page[SchoolOut]:
    return paginate(models.School.objects.all(), page, SchoolOut, jurisdiction_id=jurisdiction_id)


@router.get("/schools/{school_id}", response=SchoolOut)
def get_school(request: HttpRequest, school_id: int) -> SchoolOut:
    return SchoolOut.model_validate(get_object_or_404(models.School.objects.all(), pk=school_id))


class SchoolTermOut(Schema):
    id: int
    jurisdiction_id: int
    year: int
    term: int
    start_date: date
    end_date: date


@router.get("/school-terms", response=Page[SchoolTermOut])
def list_school_terms(
    request: HttpRequest,
    page: Query[PageParams],
    jurisdiction_id: int | None = None,
    year: int | None = None,
    term: int | None = None,
) -> Page[SchoolTermOut]:
    return paginate(
        models.SchoolTerm.objects.all(), page, SchoolTermOut, jurisdiction_id=jurisdiction_id, year=year, term=term
    )


@router.get("/school-terms/{school_term_id}", response=SchoolTermOut)
def get_school_term(request: HttpRequest, school_term_id: int) -> SchoolTermOut:
    return SchoolTermOut.model_validate(get_object_or_404(models.SchoolTerm.objects.all(), pk=school_term_id))
