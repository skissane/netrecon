"""The collector's scheduler (PLAN.md section 6).

Each Job runs every ``interval`` seconds, plus a random jitter, in a thread of
its own, so a slow or stuck job never holds up the others. A job that fails
(returns False or raises) is retried at its usual interval once, then backs
off, doubling the wait after each further failure up to ``max_backoff``. A
job still running past its ``timeout`` is reported, counted as a failure, and
not started again until it finishes, since a thread can't be killed.

The clock and the way jobs are started are parameters, so the tests can run
the scheduler with a fake clock and without threads. A long-running listener
(the Phase 3 passive sniffer) can be a job that runs until stopped, with a
timeout longer than the collector will ever run.
"""

import logging
import math
import random
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol, override

from django.db import connections
from django.utils import timezone

logger = logging.getLogger(__name__)

# How long a job may take beyond its timeout to record what happened (its tool
# is given the timeout, so it should have stopped by then) before it's reported.
OVERRUN_GRACE = 5.0
# The longest the scheduler sleeps, so ``on_tick`` (the heartbeat) runs at
# least this often.
MAX_SLEEP = 30.0
# How often the scheduler checks on running jobs.
POLL_INTERVAL = 1.0
# How long shutdown waits for running jobs.
SHUTDOWN_GRACE = 5.0
# The most the first runs are spread over after the collector starts, so a
# restart (an upgrade) is checked in seconds, not a tenth of the longest interval.
FIRST_RUN_SPREAD = 30.0


@dataclass(frozen=True)
class Job:
    """A discovery source to run on a schedule. ``run`` is called with the
    timeout (for the tool it runs) and returns whether it succeeded."""

    name: str
    interval: float
    timeout: float
    run: Callable[[float], bool]
    # The random delay added to each wait, as a fraction of ``interval``.
    jitter: float = 0.1
    # The longest wait between runs after repeated failures.
    max_backoff: float = 3600.0
    # On-demand polling jobs are excluded from SourceSchedule snapshots and "Run now".
    on_demand: bool = False

    def backoff(self, failures: int) -> float:
        """Base wait in seconds before jitter, after ``failures`` failures in a row."""
        if failures > 1:
            return min(self.interval * (1 << (failures - 1)), max(self.max_backoff, self.interval))
        return self.interval

    def delay(self, failures: int, random_fraction: float) -> float:
        """Seconds until the next run, after ``failures`` failures in a row."""
        return self.backoff(failures) + self.jitter * self.interval * random_fraction

    def first_run_window(self) -> float:
        """The most seconds after the collector starts before the first run is due."""
        return first_run_window(self.interval, self.jitter)


def first_run_window(interval: float, jitter: float = Job.jitter) -> float:
    """The most seconds after the collector starts before a job's first run is due."""
    return min(jitter * interval, FIRST_RUN_SPREAD)


@dataclass(frozen=True)
class JobSnapshot:
    """The persisted view of a scheduled job's state, emitted only on transitions."""

    name: str
    interval: timedelta
    continuous: bool
    running: bool
    started_at: datetime | None
    next_due: datetime | None
    failures: int
    backoff_seconds: float


class Clock(Protocol):
    def now(self) -> float:
        """Seconds since some fixed point (a monotonic clock)."""
        ...

    def wait(self, stop: threading.Event, seconds: float) -> None:
        """Sleep for ``seconds``, or until ``stop`` is set."""
        ...


class MonotonicClock(Clock):
    @override
    def now(self) -> float:
        return time.monotonic()

    @override
    def wait(self, stop: threading.Event, seconds: float) -> None:
        stop.wait(seconds)


class Running(Protocol):
    """A started job run: a thread, or a stand-in for one in the tests."""

    def is_alive(self) -> bool: ...

    def join(self, timeout: float | None = None) -> None: ...


Spawn = Callable[[str, Callable[[], None]], Running]


def spawn_thread(name: str, target: Callable[[], None]) -> Running:
    """Run ``target`` in a daemon thread, which closes its database
    connections when it's done (Django opens one per thread)."""

    def run() -> None:
        try:
            target()
        finally:
            connections.close_all()

    # A daemon thread, so a stuck job can't stop the collector from exiting.
    thread = threading.Thread(target=run, name=f"job-{name}", daemon=True)
    thread.start()
    return thread


@dataclass
class _JobState:
    job: Job
    next_due: float
    next_due_wall: datetime | None = None
    failures: int = 0
    backoff_seconds: float = 0.0
    running: Running | None = None
    started: float = 0.0
    started_wall: datetime | None = None
    succeeded: bool = False
    timed_out: bool = False
    runs: int = 0


class Scheduler:
    def __init__(
        self,
        jobs: Sequence[Job],
        *,
        on_tick: Callable[[], None] = lambda: None,
        on_timeout: Callable[[Job], None] = lambda job: None,
        on_state_change: Callable[[Sequence[JobSnapshot]], None] = lambda snapshots: None,
        clock: Clock | None = None,
        wall_clock: Callable[[], datetime] = timezone.now,
        spawn: Spawn = spawn_thread,
        random_fraction: Callable[[], float] = random.random,
        request_poll_interval: float | None = None,
    ) -> None:
        """``on_tick`` runs on every pass of the loop (at least every
        MAX_SLEEP seconds, or ``request_poll_interval`` if set); ``on_timeout``
        runs when a job overruns; ``on_state_change`` receives snapshots of jobs
        whose state changed since the last pass."""
        names = [job.name for job in jobs]
        if len(set(names)) != len(names):
            raise ValueError(f"Job names must be unique: {names}")
        self.clock = clock or MonotonicClock()
        self._wall_clock = wall_clock
        self._on_tick = on_tick
        self._on_timeout = on_timeout
        self._on_state_change = on_state_change
        self._spawn = spawn
        self._random = random_fraction
        self._request_poll_interval = request_poll_interval
        start = self.clock.now()
        start_wall = self._wall_clock()
        # The first runs are spread over each job's jitter, up to FIRST_RUN_SPREAD, so they don't all start at once.
        self._states: list[_JobState] = []
        for job in jobs:
            initial_delay = job.first_run_window() * self._random()
            self._states.append(
                _JobState(
                    job,
                    next_due=start + initial_delay,
                    next_due_wall=start_wall + timedelta(seconds=initial_delay),
                )
            )
        self._last_emitted: dict[str, JobSnapshot] = {}

    @property
    def jobs(self) -> list[Job]:
        return [state.job for state in self._states]

    def state(self, name: str) -> _JobState:
        return next(state for state in self._states if state.job.name == name)

    def snapshots(self) -> list[JobSnapshot]:
        """Current state snapshot for every scheduled job."""
        return [self._snapshot(state) for state in self._states if not state.job.on_demand]

    def trigger_now(self, name: str) -> bool:
        """Move an idle, non-continuous job's next run to now. Returns False if
        the job is unknown, already running, continuous, or on-demand."""
        state = next((s for s in self._states if s.job.name == name), None)
        if state is None or state.running is not None or math.isinf(state.job.timeout) or state.job.on_demand:
            return False
        state.next_due = self.clock.now()
        state.next_due_wall = self._wall_clock()
        return True

    def running_since(self, name: str) -> datetime | None:
        """When a running, non-continuous job started; None otherwise."""
        state = next((s for s in self._states if s.job.name == name), None)
        if state is None or state.running is None or math.isinf(state.job.timeout) or state.job.on_demand:
            return None
        return state.started_wall

    def run(self, stop: threading.Event) -> None:
        """Run the jobs until ``stop`` is set, then wait up to SHUTDOWN_GRACE
        seconds for any that are running."""
        while not stop.is_set():
            self.step()
            if stop.is_set():
                break
            self.clock.wait(stop, self._sleep_time())
        self._shutdown()

    def step(self) -> None:
        """One pass: collect finished runs, tick, start due jobs, and report
        any state transitions."""
        for state in self._states:
            self._check(state)
        try:
            self._on_tick()
        except Exception:
            logger.exception("Scheduler tick failed")
        for state in self._states:
            if state.running is None and self.clock.now() >= state.next_due:
                self._start(state)
        self._emit_changes()

    def _snapshot(self, state: _JobState) -> JobSnapshot:
        continuous = math.isinf(state.job.timeout)
        is_running = state.running is not None
        return JobSnapshot(
            name=state.job.name,
            interval=timedelta(seconds=state.job.interval),
            continuous=continuous,
            running=is_running,
            started_at=state.started_wall if is_running else None,
            next_due=None if is_running else state.next_due_wall,
            failures=state.failures,
            backoff_seconds=state.backoff_seconds,
        )

    def _emit_changes(self) -> None:
        changed = [snap for snap in self.snapshots() if self._last_emitted.get(snap.name) != snap]
        if not changed:
            return
        try:
            self._on_state_change(changed)
        except Exception:
            logger.exception("Reporting scheduler state change failed")
            return
        for snap in changed:
            self._last_emitted[snap.name] = snap

    def _start(self, state: _JobState) -> None:
        job = state.job
        state.started = self.clock.now()
        state.started_wall = self._wall_clock()
        state.next_due_wall = None
        state.succeeded = False
        state.timed_out = False
        state.runs += 1

        def target() -> None:
            try:
                state.succeeded = job.run(job.timeout)
            except Exception:
                logger.exception("Job %s failed", job.name)

        state.running = self._spawn(job.name, target)
        # A spawner that runs the job straight away (as in the tests) is
        # already done.
        self._check(state)

    def _check(self, state: _JobState) -> None:
        if state.running is None:
            return
        now = self.clock.now()
        if state.running.is_alive():
            if not state.timed_out and now > state.started + state.job.timeout + OVERRUN_GRACE:
                state.timed_out = True
                state.failures += 1
                state.backoff_seconds = state.job.backoff(state.failures) if state.failures > 1 else 0.0
                logger.error("Job %s has run for over %gs", state.job.name, state.job.timeout)
                try:
                    self._on_timeout(state.job)
                except Exception:
                    logger.exception("Reporting job %s's timeout failed", state.job.name)
            return
        state.running = None
        # An overrun was counted as a failure already.
        if not state.timed_out:
            state.failures = 0 if state.succeeded else state.failures + 1
        state.backoff_seconds = state.job.backoff(state.failures) if state.failures > 1 else 0.0
        delay = state.job.delay(state.failures, self._random())
        state.next_due = now + delay
        state.next_due_wall = self._wall_clock() + timedelta(seconds=delay)
        if state.failures > 1:
            logger.warning(
                "Job %s has failed %d times in a row; next run in %.0fs",
                state.job.name,
                state.failures,
                state.next_due - now,
            )

    def _sleep_time(self) -> float:
        now = self.clock.now()
        cap = MAX_SLEEP if self._request_poll_interval is None else min(MAX_SLEEP, self._request_poll_interval)
        wake = now + cap
        for state in self._states:
            if state.running is None:
                wake = min(wake, state.next_due)
            elif not math.isinf(state.job.timeout):
                wake = min(wake, now + POLL_INTERVAL)
        return max(0.0, wake - now)

    def _shutdown(self) -> None:
        deadline = time.monotonic() + SHUTDOWN_GRACE
        for state in self._states:
            if state.running is not None:
                state.running.join(max(0.0, deadline - time.monotonic()))
                if state.running.is_alive():
                    logger.warning("Job %s was still running at shutdown", state.job.name)
                state.running = None
        self._emit_changes()
