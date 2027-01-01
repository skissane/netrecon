"""Tests for the REST API's setup (api/main.py)."""

import pytest
from django.contrib.auth.models import User
from django.test import Client
from django.urls import reverse

from netrecon.core.models import Jurisdiction


@pytest.mark.django_db
@pytest.mark.parametrize("name", ["api:openapi-view", "api:openapi-json"])
def test_docs_need_a_superuser(client: Client, name: str) -> None:
    url = reverse(name)
    login = f"{reverse('admin:login')}?next={url}"
    response = client.get(url)
    assert (response.status_code, response.headers["Location"]) == (302, login)
    client.force_login(User.objects.create_user("staff", is_staff=True))
    response = client.get(url)
    assert (response.status_code, response.headers["Location"]) == (302, login)


def test_docs(admin_client: Client) -> None:
    assert reverse("api:openapi-view") == "/api/v1/docs"
    page = admin_client.get(reverse("api:openapi-view"))
    assert page.status_code == 200
    assert b"swagger-ui" in page.content
    schema = admin_client.get(reverse("api:openapi-json")).json()
    expected = {"/api/v1/published-apps"}
    for resource, parameter in RESOURCES.items():
        url = f"/api/v1/{resource}"
        expected.update((url, f"{url}/{{{parameter}}}"))
    assert set(schema["paths"]) == expected
    assert all(set(methods) == {"get"} for methods in schema["paths"].values())
    for component in schema["components"]["schemas"].values():
        assert not {"api_key", "raw_output", "last_error", "content_id", "attribution_note", "os_user"} & set(
            component.get("properties", {})
        )
    schemes = schema["components"]["securitySchemes"]
    assert schemes["APITokenAuth"]["scheme"] == "bearer"
    assert schemes["ServiceTokenAuth"] == {"type": "apiKey", "in": "header", "name": "Cf-Access-Jwt-Assertion"}


RESOURCES = {
    "devices": "device_id",
    "jurisdictions": "jurisdiction_id",
    "schools": "school_id",
    "school-terms": "school_term_id",
    "facts": "fact_id",
    "events": "event_id",
    "scan-requests": "scan_request_id",
    "scan-runs": "scan_run_id",
    "activities": "activity_id",
    "activitywatch-targets": "activity_watch_target_id",
    "adb-targets": "adb_target_id",
    "cast-statuses": "cast_status_id",
    "ai-usage-targets": "ai_usage_target_id",
    "ai-usage-samples": "ai_usage_sample_id",
    "ai-usage-limits": "ai_usage_limit_id",
    "update-check-states": "update_check_state_id",
    "upgrade-runs": "upgrade_run_id",
}


@pytest.mark.django_db
@pytest.mark.parametrize("resource", RESOURCES)
def test_read_only(client: Client, admin_client: Client, resource: str) -> None:
    if resource == "jurisdictions":
        Jurisdiction.objects.all().delete()  # Seeded by migration 0002.
    url = f"/api/v1/{resource}"
    for path in (url, f"{url}/1"):
        assert client.get(path).status_code == 401
        assert admin_client.post(path).status_code == 405
    assert admin_client.get(url).json() == {"count": 0, "items": []}
    assert admin_client.get(f"{url}/1").status_code == 404
    assert admin_client.get(f"{url}/bad").status_code == 422
    for params in ({"limit": 1001}, {"offset": -1}):
        assert admin_client.get(url, params).status_code == 422
