#!/usr/bin/env python3
"""Deploy a commit to netrecon from CI, through Cloudflare Access with a service token (#283).

ci.yml's ``deploy`` job runs it once ``publish`` has pushed the commit's image.
It posts the commit to netrecon's deploy endpoint, then polls the upgrade's
status until the host runs it, so a failed upgrade fails the job. A commit that
master has moved on from isn't a failure: the later commit's own job deploys it.
In notify mode, netrecon only runs its update check, and the job ends there.

It reads ``DEPLOY_HOSTNAME``, ``DEPLOY_CLIENT_ID``, ``DEPLOY_CLIENT_SECRET`` and
``DEPLOY_SHA`` from the environment, and does nothing if the hostname is unset.
It uses only the standard library, so the job installs nothing.
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from email.message import Message
from typing import IO, override

DEPLOY_PATH = "/api/v1/deploy/"
STATUS_PATH = "/api/v1/deploy/status/"
REQUEST_TIMEOUT = 60.0
# How long to keep asking while the image isn't published yet or another upgrade runs.
RETRY_FOR = 15 * 60.0
RETRY_EVERY = 30.0
# The host's upgrade service gives up after 30 minutes.
POLL_FOR = 35 * 60.0
POLL_EVERY = 10.0

type Send = Callable[[str, str, Mapping[str, str], bytes | None], tuple[int, bytes]]


class DeployError(Exception):
    """The deploy failed; the message says why."""


@dataclass(frozen=True)
class Config:
    hostname: str
    client_id: str
    client_secret: str
    sha: str


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Access answers a missing or bad service token with a redirect to its login page."""

    @override
    def redirect_request(
        self, req: urllib.request.Request, fp: IO[bytes], code: int, msg: str, headers: Message, newurl: str
    ) -> None:
        return None


def urllib_send(method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> tuple[int, bytes]:
    """One HTTPS request, returning the status and body, or raising OSError if there's no answer."""
    request = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=REQUEST_TIMEOUT) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        with error:
            return error.code, error.read()


@dataclass(frozen=True)
class Phase:
    """One phase of the host's upgrade, as the status endpoint reports it."""

    name: str
    seconds: float | None
    running: bool


def parse_phases(value: object) -> list[Phase]:
    """The status's well-formed phases."""
    phases = []
    for item in value if isinstance(value, list) else []:
        if not isinstance(item, dict) or not isinstance(name := item.get("name"), str):
            continue
        seconds = item.get("seconds")
        if isinstance(seconds, bool) or not isinstance(seconds, int | float):
            seconds = None
        phases.append(Phase(name, seconds, item.get("running") is True))
    return phases


def format_seconds(seconds: float | None) -> str:
    """Such as "4.2s" or "1m 21s"; "?" if unknown."""
    if seconds is None:
        return "?"
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, rest = divmod(round(seconds), 60)
    return f"{minutes}m {rest}s"


def phases_table(sha: str, phases: Sequence[Phase]) -> str:
    """The phases as a Markdown table, for the job summary."""
    total = sum(phase.seconds or 0 for phase in phases)
    lines = [f"### Deploy {sha[:7]}", "", "| Phase | Time |", "| --- | --: |"]
    lines += [f"| {phase.name} | {format_seconds(phase.seconds)} |" for phase in phases]
    lines += [f"| total | {format_seconds(total)} |", ""]
    return "\n".join(lines)


class Deployer:
    def __init__(
        self,
        config: Config,
        send: Send = urllib_send,
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config
        self.send = send
        self.sleep = sleep
        self.clock = clock
        # The upgrade's phases, from the last status that had them.
        self.phases: list[Phase] = []

    def _request(self, method: str, path: str, payload: object = None) -> tuple[int, dict[str, object]] | None:
        """The status and JSON body, or None if netrecon didn't answer (it restarts during an upgrade)."""
        headers = {
            "CF-Access-Client-Id": self.config.client_id,
            "CF-Access-Client-Secret": self.config.client_secret,
            "Accept": "application/json",
            "User-Agent": "netrecon-ci-deploy",
        }
        body = None
        if payload is not None:
            body = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        try:
            status, data = self.send(method, f"https://{self.config.hostname}{path}", headers, body)
        except OSError as error:
            say(f"{method} {path}: {error}")
            return None
        if status in (301, 302, 303, 307, 308, 401, 403):
            raise DeployError(f"{method} {path}: HTTP {status}: Access refused the service token")
        try:
            parsed = json.loads(data)
        except ValueError:
            parsed = None
        if not isinstance(parsed, dict):
            # Cloudflare's own error pages, such as 502 while the web container restarts.
            say(f"{method} {path}: HTTP {status}")
            return None
        return status, parsed

    def start(self) -> str:
        """Post the commit, retrying while netrecon says to; returns the result."""
        deadline = self.clock() + RETRY_FOR
        while True:
            answer = self._request("POST", DEPLOY_PATH, {"sha": self.config.sha})
            if answer is not None:
                status, body = answer
                result, detail = str(body.get("result", "")), str(body.get("detail", ""))
                say(f"deploy: {result or f'HTTP {status}'}: {detail}")
                if result in ("requested", "current", "notified", "superseded"):
                    return result
                if result != "retry":
                    raise DeployError(detail or f"HTTP {status}")
            if self.clock() >= deadline:
                raise DeployError("gave up retrying")
            self.sleep(RETRY_EVERY)

    def wait(self) -> str:
        """Poll the upgrade until it runs the commit; returns ``deployed`` or ``superseded``."""
        sha = self.config.sha
        deadline = self.clock() + POLL_FOR
        last = ""
        while self.clock() < deadline:
            self.sleep(POLL_EVERY)
            answer = self._request("GET", STATUS_PATH)
            if answer is None or answer[0] != 200:
                continue
            state, summary = str(answer[1].get("state", "")), str(answer[1].get("summary", ""))
            target, running = str(answer[1].get("target_sha", "")), str(answer[1].get("running_sha", ""))
            if phases := parse_phases(answer[1].get("phases")):
                self.phases = phases
                if phases[-1].running:
                    summary += f"; {phases[-1].name}"
            if summary != last:
                say(f"status: {summary}")
                last = summary
            if target and target != sha:
                # A later commit's deploy replaced this one's request.
                return "superseded"
            if state == "ok" and running == sha:
                return "deployed"
            if state == "failed":
                raise DeployError(summary)
        raise DeployError(f"timed out; last status: {last or 'none'}")

    def run(self) -> str:
        result = self.start()
        return self.wait() if result == "requested" else result


def say(message: str) -> None:
    print(message, flush=True)


def report_phases(sha: str, phases: Sequence[Phase], summary_path: str) -> None:
    """Print the phases' times, and add them to the job summary file if there is one."""
    if not phases:
        return
    say("phases: " + ", ".join(f"{phase.name} {format_seconds(phase.seconds)}" for phase in phases))
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as summary:
            summary.write(phases_table(sha, phases))


def config_from(env: Mapping[str, str]) -> Config | None:
    """The deploy's settings, or None if no hostname is set."""
    hostname = env.get("DEPLOY_HOSTNAME", "").strip()
    if not hostname:
        return None
    values = {name: env.get(name, "").strip() for name in ("DEPLOY_CLIENT_ID", "DEPLOY_CLIENT_SECRET", "DEPLOY_SHA")}
    if missing := [name for name, value in values.items() if not value]:
        raise DeployError(f"{', '.join(missing)} not set")
    return Config(hostname, values["DEPLOY_CLIENT_ID"], values["DEPLOY_CLIENT_SECRET"], values["DEPLOY_SHA"].lower())


def main(
    env: Mapping[str, str] | None = None,
    send: Send = urllib_send,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> int:
    env = os.environ if env is None else env
    try:
        config = config_from(env)
        if config is None:
            say("::notice::deploy skipped: DEPLOY_HOSTNAME not set")
            return 0
        deployer = Deployer(config, send, sleep=sleep, clock=clock)
        try:
            result = deployer.run()
        finally:
            report_phases(config.sha, deployer.phases, env.get("GITHUB_STEP_SUMMARY", ""))
    except DeployError as error:
        say(f"::error::deploy failed: {error}")
        return 1
    if result == "superseded":
        say(f"::notice::{config.sha[:7]} superseded; a later commit's deploy covers it")
    elif result == "notified":
        say(f"::notice::{config.sha[:7]} not deployed: notify mode")
    else:
        say(f"{config.sha[:7]} {result}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
