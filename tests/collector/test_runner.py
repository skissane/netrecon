import logging
import os
import signal
import threading
from io import StringIO

import pytest
from django.core.management import call_command

from netrecon.collector import runner


def test_run_calls_work_until_stopped() -> None:
    stop = threading.Event()
    calls = []

    def work() -> None:
        calls.append(1)
        if len(calls) == 3:
            stop.set()

    runner.run(stop, 0, work)
    assert len(calls) == 3


def test_run_survives_failing_pass(caplog: pytest.LogCaptureFixture) -> None:
    stop = threading.Event()
    calls = []

    def work() -> None:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("boom")
        stop.set()

    runner.run(stop, 0, work)
    assert len(calls) == 2
    assert "Collector pass failed" in caplog.text


def test_stop_on_signals() -> None:
    previous = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)
    try:
        stop = threading.Event()
        runner.stop_on_signals(stop)
        os.kill(os.getpid(), signal.SIGTERM)
        assert stop.wait(5)
    finally:
        signal.signal(signal.SIGTERM, previous[0])
        signal.signal(signal.SIGINT, previous[1])


def test_command_once(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="netrecon"):
        call_command("collector", "--once", stdout=StringIO())
    assert "Collector alive" in caplog.text


def test_command_loops_until_signal(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(stop: threading.Event, interval: float) -> None:
        assert interval == 5
        stop.set()

    monkeypatch.setattr(runner, "stop_on_signals", lambda stop: None)
    monkeypatch.setattr(runner, "run", fake_run)
    call_command("collector", "--interval", "5")
