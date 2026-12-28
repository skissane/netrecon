"""The deploy endpoints CI calls through Cloudflare Access with a service token (#283).

They live under their own path, which a separate Access application with only
a Service Auth policy covers, so the token never reaches the rest of the UI.
Every request must carry that application's JWT for a trusted service token.
"""

import json
import logging
from collections.abc import Callable

from django.http import Http404, HttpRequest, HttpResponse, JsonResponse
from django.utils import timezone
from django.utils.cache import add_never_cache_headers
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from netrecon.core import cf_access, deploy

logger = logging.getLogger(__name__)

MAX_BODY_BYTES = 1024

type View = Callable[[HttpRequest], HttpResponse]


def _reply(payload: dict[str, object], status: int = 200) -> JsonResponse:
    response = JsonResponse(payload, status=status)
    add_never_cache_headers(response)
    return response


def _service_token_view(view: Callable[[HttpRequest, str], HttpResponse]) -> View:
    """Run ``view`` with the trusted service token's client ID, else answer 403 (or 404 when deploys are off)."""

    def wrapped(request: HttpRequest) -> HttpResponse:
        if not cf_access.deploy_is_enabled():
            raise Http404
        token = request.headers.get(cf_access.HEADER_NAME, "")
        client_id, reason = cf_access.verify_service_token(token) if token else (None, "no Access token")
        if client_id is None:
            # The reason can be PyJWT's own message, so it goes only to the log.
            logger.info("deploy: forbidden: %s", reason)
            return _reply({"detail": "forbidden"}, status=403)
        return view(request, client_id)

    return wrapped


@require_POST
def start_deploy(request: HttpRequest, client_id: str) -> HttpResponse:
    """Ask the host to upgrade to the posted ``{"sha": ...}``."""
    if len(request.body) > MAX_BODY_BYTES:
        return _reply({"detail": "body too large"}, status=413)
    try:
        body = json.loads(request.body)
    except ValueError:
        body = None
    sha = deploy.parse_sha(body.get("sha") if isinstance(body, dict) else None)
    if sha is None:
        return _reply({"detail": 'expected {"sha": <full commit SHA>}'}, status=400)
    outcome = deploy.deploy(sha, client_id, timezone.now())
    logger.info("deploy %s by %s: %s: %s", sha[:7], client_id, outcome.result, outcome.detail)
    return _reply({"result": outcome.result, "detail": outcome.detail}, status=outcome.http_status)


@require_GET
def deploy_status(request: HttpRequest, client_id: str) -> HttpResponse:
    """The upgrade's state, which CI polls after a deploy."""
    return _reply(deploy.status(timezone.now()))


start_deploy_view = csrf_exempt(_service_token_view(start_deploy))
deploy_status_view = _service_token_view(deploy_status)
