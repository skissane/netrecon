"""Tests for the REST API's setup (api/main.py)."""

import pytest
from django.contrib.auth.models import User
from django.test import Client
from django.urls import reverse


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
    assert set(schema["paths"]) == {"/api/v1/devices", "/api/v1/devices/{device_id}", "/api/v1/published-apps"}
    assert schema["components"]["securitySchemes"]["APITokenAuth"]["scheme"] == "bearer"
