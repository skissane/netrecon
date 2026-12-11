import pytest
from pytest_django.fixtures import Settings

from netrecon.core import version

SHA_40 = "0123456789abcdef0123456789abcdef01234567"


@pytest.mark.parametrize(
    ("image", "expected"),
    [
        (f"ghcr.io/skissane/netrecon:sha-{SHA_40}", SHA_40),
        (f"ghcr.io/skissane/netrecon:sha-{SHA_40.upper()}", SHA_40),
        ("ghcr.io/skissane/netrecon:sha-0123456", "0123456"),
        (f"netrecon:local-{SHA_40}", SHA_40),
        ("netrecon:local-abcdef1234", "abcdef1234"),
        (f"ghcr.io/skissane/netrecon:sha-{SHA_40}@sha256:{'a' * 64}", SHA_40),
        (f"registry.example:5000/org/netrecon:sha-{SHA_40}", SHA_40),
        ("registry.example:5000/org/netrecon", ""),
        ("ghcr.io/skissane/netrecon:latest", ""),
        ("ghcr.io/skissane/netrecon:sha-123456", ""),
        (f"ghcr.io/skissane/netrecon:sha-{SHA_40}0", ""),
        ("ghcr.io/skissane/netrecon:sha-zzzzzzz", ""),
        ("", ""),
        ("   ", ""),
    ],
)
def test_parse_image_sha(image: str, expected: str) -> None:
    assert version.parse_image_sha(image) == expected


@pytest.mark.parametrize(
    ("image", "expected"),
    [
        (f"ghcr.io/skissane/netrecon:sha-{SHA_40}", "skissane/netrecon"),
        (f"GHCR.IO/Owner/Repo:sha-{SHA_40}@sha256:{'b' * 64}", "owner/repo"),
        ("ghcr.io/skissane/netrecon:latest", "skissane/netrecon"),
        ("ghcr.io/skissane/netrecon", "skissane/netrecon"),
        ("netrecon:local-0123456", None),
        ("docker.io/skissane/netrecon:latest", None),
        ("ghcr.io/onlyone", None),
        ("ghcr.io/", None),
        ("", None),
    ],
)
def test_parse_ghcr_repo(image: str, expected: str | None) -> None:
    assert version.parse_ghcr_repo(image) == expected


def test_running_sha_precedence(settings: Settings) -> None:
    settings.NETRECON_IMAGE = f"ghcr.io/skissane/netrecon:sha-{SHA_40}"
    settings.NETRECON_COMMIT_ID = "fedcba9"
    assert version.running_sha() == SHA_40

    settings.NETRECON_IMAGE = "ghcr.io/skissane/netrecon:latest"
    assert version.running_sha() == "fedcba9"

    settings.NETRECON_IMAGE = ""
    assert version.running_sha() == "fedcba9"

    settings.NETRECON_COMMIT_ID = ""
    assert version.running_sha() == ""


def test_urls_and_short_sha() -> None:
    assert version.short_sha(SHA_40) == "0123456"
    assert version.commit_url(SHA_40, base="https://github.com/example/netrecon/commit/") == (
        f"https://github.com/example/netrecon/commit/{SHA_40}"
    )
    assert version.commit_url("", base="https://github.com/example/netrecon/commit/") == ""
    assert version.compare_url("example/netrecon", "1111111", "2222222") == (
        "https://github.com/example/netrecon/compare/1111111...2222222"
    )
