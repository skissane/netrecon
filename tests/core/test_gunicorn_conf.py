from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from gunicorn.config import Config

from netrecon import gunicorn_conf


def _environ(**extra: str) -> dict[str, Any]:
    return {
        "REQUEST_METHOD": "GET",
        "RAW_URI": "/admin/",
        "PATH_INFO": "/admin/",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "REMOTE_ADDR": "192.0.2.1",
        **extra,
    }


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({}, "192.0.2.1"),
        ({"HTTP_X_FORWARDED_FOR": "198.51.100.9, 198.51.100.7"}, "198.51.100.7"),
        ({"HTTP_X_FORWARDED_FOR": "2001:db8::7"}, "2001:db8::7"),
        ({"HTTP_X_FORWARDED_FOR": " "}, "-"),
        ({"HTTP_CF_CONNECTING_IP": "198.51.100.8", "HTTP_X_FORWARDED_FOR": "198.51.100.7"}, "198.51.100.8"),
    ],
)
def test_client(headers: dict[str, str], expected: str) -> None:
    assert gunicorn_conf.client(_environ(**headers)) == expected


def test_client_without_peer() -> None:
    assert gunicorn_conf.client({}) == "-"


def test_is_own_healthcheck() -> None:
    assert gunicorn_conf.is_own_healthcheck(_environ(PATH_INFO="/healthz/", REMOTE_ADDR="127.0.0.1"))
    assert not gunicorn_conf.is_own_healthcheck(_environ(PATH_INFO="/healthz/"))
    assert not gunicorn_conf.is_own_healthcheck(_environ(REMOTE_ADDR="127.0.0.1"))


def test_combined_format() -> None:
    expected = '%(client)s - %(user)s "%(r)s" %(s)s %(b)s "%(f)s" "%(a)s"'
    assert gunicorn_conf.combined_format(timestamps=False) == expected
    assert " %(t)s " in gunicorn_conf.combined_format(timestamps=True)


def _log(environ: dict[str, Any]) -> None:
    cfg = Config()
    cfg.set("accesslog", "-")
    cfg.set("access_log_format", gunicorn_conf.combined_format(timestamps=False))
    resp = SimpleNamespace(status="200 OK", sent=12, headers=[])
    gunicorn_conf.AccessLogger(cfg).access(resp, SimpleNamespace(headers=[]), environ, timedelta(milliseconds=5))


def test_access_logs_client_and_user(capsys: pytest.CaptureFixture[str]) -> None:
    _log(
        _environ(
            HTTP_CF_CONNECTING_IP="198.51.100.8",
            HTTP_CF_ACCESS_AUTHENTICATED_USER_EMAIL="user@example.com",
            HTTP_USER_AGENT="curl/8",
        )
    )
    assert capsys.readouterr().out == '198.51.100.8 - user@example.com "GET /admin/ HTTP/1.1" 200 12 "-" "curl/8"\n'


def test_access_without_proxy(capsys: pytest.CaptureFixture[str]) -> None:
    _log(_environ())
    assert capsys.readouterr().out == '192.0.2.1 - - "GET /admin/ HTTP/1.1" 200 12 "-" "-"\n'


def test_access_skips_own_healthcheck(capsys: pytest.CaptureFixture[str]) -> None:
    _log(_environ(PATH_INFO="/healthz/", RAW_URI="/healthz/", REMOTE_ADDR="127.0.0.1"))
    assert capsys.readouterr().out == ""


def test_module_settings() -> None:
    assert gunicorn_conf.accesslog == "-"
    assert gunicorn_conf.logger_class is gunicorn_conf.AccessLogger
