"""Running version and container image reference helpers.

The running commit SHA comes from the container image tag (``sha-<commit>`` or
``local-<commit>`` in ``NETRECON_IMAGE``) when present, falling back to the
build-time ``NETRECON_COMMIT_ID``.
"""

import re

from django.conf import settings

# Git's default abbreviated object name length, also what GitHub displays.
SHORT_SHA_LENGTH = 7

_IMAGE_SHA_TAG = re.compile(r"^(?:sha|local)-([0-9a-fA-F]{7,40})$")
_GHCR_PREFIX = "ghcr.io/"
_GHCR_SEGMENT = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*$")


def parse_image_sha(image: str) -> str:
    """Extract the commit SHA from a ``sha-<hex>`` or ``local-<hex>`` image tag, or ``""``."""
    ref = image.strip()
    if not ref:
        return ""
    ref, _, _ = ref.partition("@")
    last_segment = ref.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return ""
    _, tag = last_segment.rsplit(":", 1)
    match = _IMAGE_SHA_TAG.fullmatch(tag)
    return match.group(1).lower() if match else ""


def parse_ghcr_repo(image: str) -> str | None:
    """Return the lowercased ``<owner>/<name>`` repository path for a ``ghcr.io`` image, else ``None``."""
    ref = image.strip()
    if not ref:
        return None
    ref, _, _ = ref.partition("@")
    if not ref.lower().startswith(_GHCR_PREFIX):
        return None
    rest = ref[len(_GHCR_PREFIX) :]
    if not rest:
        return None
    # Strip any :tag from the final path segment.
    parts = rest.split("/")
    parts[-1] = parts[-1].rsplit(":", 1)[0]
    lowered = [part.lower() for part in parts]
    if len(lowered) < 2 or not all(_GHCR_SEGMENT.fullmatch(part) for part in lowered):
        return None
    return "/".join(lowered)


def running_sha() -> str:
    """The running commit SHA: from ``NETRECON_IMAGE`` when tagged with one, else ``NETRECON_COMMIT_ID``."""
    return parse_image_sha(settings.NETRECON_IMAGE) or settings.NETRECON_COMMIT_ID


def short_sha(sha: str) -> str:
    """Abbreviate ``sha`` to ``SHORT_SHA_LENGTH`` characters."""
    return sha[:SHORT_SHA_LENGTH]


def commit_url(sha: str, *, base: str | None = None) -> str:
    """GitHub commit URL for ``sha``, or ``""`` when ``sha`` is empty."""
    url_base = settings.NETRECON_COMMIT_URL_BASE if base is None else base
    if not sha or not url_base:
        return ""
    return f"{url_base}{sha}"


def compare_url(repo: str, base_sha: str, target_sha: str) -> str:
    """GitHub compare URL from ``base_sha`` to ``target_sha``."""
    return f"https://github.com/{repo}/compare/{base_sha}...{target_sha}"
