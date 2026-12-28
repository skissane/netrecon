import math
import threading
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import override

import pytest

from netrecon.collector import scheduler
from netrecon.collector.scheduler import Job, JobSnapshot, Scheduler, first_run_window


class FakeClock(scheduler.Clock):
    """A clock that only moves when the scheduler waits, and stops the
    scheduler once it reaches ``until``."""

    def __init__(self, until: float = 0.0) -> None:
        self.time = 1000.0
        self.until = 1000.0 + until
        self.waits: list[float] = []

    @override
    def now(self) -> float:
        return self.time

    @override
    def wait(self, stop: threading.Event, seconds: float) -> None:
        self.waits.append(seconds)
        self.time += seconds
        if self.time >= self.until:
            stop.set()


class Done:
    def is_alive(self) -> bool:
        return False

    def join(self, timeout: float | None = None) -> None:
        pass


def spawn_inline(name: str, target: Callable[[], None]) -> scheduler.Running:
    target()
    return Done()


class Stuck:
    """A run that never finishes."""

    def __init__(self) -> None:
        self.joined: list[float | None] = []

    def is_alive(self) -> bool:
        return True

    def join(self, timeout: float | None = None) -> None:
        self.joined.append(timeout)


class Recorder:
    """A job's run function that records when it's called."""

    def __init__(self, clock: FakeClock, results: list[bool | Exception] | None = None) -> None:
        self.clock = clock
        self.results = list(results or [])
        self.times: list[float] = []
        self.timeouts: list[float] = []

    def __call__(self, timeout: float) -> bool:
        self.times.append(self.clock.time - 1000.0)
        self.timeouts.append(timeout)
        result = self.results.pop(0) if self.results else True
        if isinstance(result, Exception):
            raise result
        return result


def run_for(seconds: float, *jobs: Job, clock: FakeClock, **kwargs: object) -> Scheduler:
    clock.until = clock.time + seconds
    sched = Scheduler(jobs, clock=clock, spawn=spawn_inline, random_fraction=lambda: 0.0, **kwargs)  # type: ignore[arg-type]
    sched.run(threading.Event())
    return sched


def test_runs_each_job_at_its_interval() -> None:
    clock = FakeClock()
    fast, slow = Recorder(clock), Recorder(clock)
    run_for(
        301,
        Job("fast", interval=60, timeout=10, run=fast),
        Job("slow", interval=300, timeout=20, run=slow),
        clock=clock,
    )
    assert fast.times == [0, 60, 120, 180, 240, 300]
    assert slow.times == [0, 300]
    assert fast.timeouts[0] == 10
    assert slow.timeouts[0] == 20


def test_jitter_delays_runs() -> None:
    clock = FakeClock()
    job = Recorder(clock)
    clock.until = clock.time + 200
    Scheduler(
        [Job("j", interval=100, timeout=10, run=job, jitter=0.1)],
        clock=clock,
        spawn=spawn_inline,
        random_fraction=lambda: 0.5,
    ).run(threading.Event())
    # 5s for the first run, then 100s plus 5s.
    assert job.times == [5, 110]


def test_first_runs_come_within_the_first_run_spread() -> None:
    clock = FakeClock()
    job = Recorder(clock)
    clock.until = clock.time + 2000
    Scheduler(
        [Job("j", interval=1800, timeout=10, run=job, jitter=0.1)],
        clock=clock,
        spawn=spawn_inline,
        random_fraction=lambda: 0.5,
    ).run(threading.Event())
    # Half of the 30s spread for the first run, not half of 180s; later runs keep the full jitter.
    assert job.times == [15, 15 + 1800 + 90]
    assert first_run_window(300) == 30
    assert first_run_window(100) == 10


def test_heartbeat_ticks_at_least_every_max_sleep() -> None:
    clock = FakeClock()
    ticks: list[float] = []
    run_for(
        600,
        Job("j", interval=600, timeout=10, run=Recorder(clock)),
        clock=clock,
        on_tick=lambda: ticks.append(clock.time),
    )
    assert max(clock.waits) == scheduler.MAX_SLEEP
    assert len(ticks) >= 600 / scheduler.MAX_SLEEP


def test_backs_off_after_repeated_failures() -> None:
    clock = FakeClock()
    job = Recorder(clock, [False, RuntimeError("boom"), False, False, True, True])
    sched = run_for(721, Job("j", interval=60, timeout=10, run=job, max_backoff=240), clock=clock)
    # One failure waits the usual interval, then 2x, 4x, capped at 4x;
    # a success goes back to the interval.
    assert job.times == [0, 60, 180, 420, 660, 720]
    assert sched.state("j").failures == 0


def test_backoff_never_shortens_the_interval() -> None:
    job = Job("j", interval=600, timeout=10, run=lambda timeout: True, max_backoff=60)
    assert job.delay(5, 0.0) == 600


def test_a_failing_job_doesnt_stop_the_others(caplog: pytest.LogCaptureFixture) -> None:
    clock = FakeClock()
    bad = Recorder(clock, [RuntimeError("boom")] * 10)
    good = Recorder(clock)
    run_for(121, Job("bad", 60, 10, bad), Job("good", 60, 10, good), clock=clock)
    assert good.times == [0, 60, 120]
    assert bad.times == [0, 60]
    assert "Job bad failed" in caplog.text


def test_a_failing_tick_doesnt_stop_the_jobs(caplog: pytest.LogCaptureFixture) -> None:
    clock = FakeClock()
    job = Recorder(clock)

    def tick() -> None:
        raise RuntimeError("database is locked")

    run_for(61, Job("j", 60, 10, job), clock=clock, on_tick=tick)
    assert job.times == [0, 60]
    assert "Scheduler tick failed" in caplog.text


def test_reports_a_job_that_overruns_and_waits_for_it(caplog: pytest.LogCaptureFixture) -> None:
    clock = FakeClock()
    stuck = Stuck()
    starts: list[str] = []
    timeouts: list[str] = []

    def spawn(name: str, target: Callable[[], None]) -> scheduler.Running:
        starts.append(name)
        if name == "stuck":
            return stuck
        return spawn_inline(name, target)

    other = Recorder(clock)
    clock.until = clock.time + 301
    sched = Scheduler(
        [Job("stuck", 60, 10, lambda timeout: True), Job("other", 60, 10, other)],
        clock=clock,
        spawn=spawn,
        on_timeout=lambda job: timeouts.append(job.name),
        random_fraction=lambda: 0.0,
    )
    sched.run(threading.Event())
    # Reported once, never started again while it's still running, and the
    # other job carried on.
    assert timeouts == ["stuck"]
    assert starts.count("stuck") == 1
    assert other.times == [0, 60, 120, 180, 240, 300]
    assert sched.state("stuck").failures == 1
    assert "Job stuck has run for over 10s" in caplog.text
    # While a job runs, the scheduler checks on it every POLL_INTERVAL.
    assert max(clock.waits) == scheduler.POLL_INTERVAL
    # Shutdown waited for it, briefly.
    assert len(stuck.joined) == 1
    joined = stuck.joined[0]
    assert joined is not None
    assert joined <= scheduler.SHUTDOWN_GRACE
    assert "Job stuck was still running at shutdown" in caplog.text


def test_an_overrun_job_runs_again_after_it_finishes() -> None:
    clock = FakeClock()
    alive = [True]
    timeouts: list[str] = []

    class Slow:
        def is_alive(self) -> bool:
            return alive[0]

        def join(self, timeout: float | None = None) -> None:
            pass

    runs: list[float] = []

    def spawn(name: str, target: Callable[[], None]) -> scheduler.Running:
        runs.append(clock.time - 1000)
        target()
        return Slow()

    sched = Scheduler(
        [Job("j", 60, 10, lambda timeout: True)],
        clock=clock,
        spawn=spawn,
        on_timeout=lambda job: timeouts.append(job.name),
        random_fraction=lambda: 0.0,
    )
    stop = threading.Event()
    for _ in range(20):
        sched.step()
        clock.wait(stop, 1)
    assert timeouts == ["j"]
    alive[0] = False
    sched.step()
    # It finished at 20s; the overrun counted as its one failure, so the next
    # run is an interval later.
    assert sched.state("j").failures == 1
    assert sched.state("j").next_due == clock.time + 60
    clock.wait(stop, 60)
    sched.step()
    assert runs == [0, 80]


def test_a_failing_timeout_report_is_logged(caplog: pytest.LogCaptureFixture) -> None:
    clock = FakeClock()

    def report(job: Job) -> None:
        raise RuntimeError("database is locked")

    sched = Scheduler(
        [Job("j", 60, 1, lambda timeout: True)],
        clock=clock,
        spawn=lambda name, target: Stuck(),
        on_timeout=report,
        random_fraction=lambda: 0.0,
    )
    sched.step()
    clock.time += 10
    sched.step()
    assert "Reporting job j's timeout failed" in caplog.text


def test_stop_before_the_first_wait() -> None:
    clock = FakeClock()
    stop = threading.Event()
    job = Recorder(clock)

    def tick() -> None:
        stop.set()

    Scheduler([Job("j", 60, 10, job)], clock=clock, spawn=spawn_inline, on_tick=tick).run(stop)
    assert len(job.times) <= 1
    assert clock.waits == []


def test_job_names_must_be_unique() -> None:
    with pytest.raises(ValueError, match="unique"):
        Scheduler([Job("j", 60, 10, lambda timeout: True)] * 2)


def test_spawn_thread_runs_the_target() -> None:
    done = threading.Event()
    running = scheduler.spawn_thread("j", done.set)
    running.join(5)
    assert done.is_set()
    assert not running.is_alive()


def test_monotonic_clock_waits_until_stopped() -> None:
    clock = scheduler.MonotonicClock()
    stop = threading.Event()
    stop.set()
    before = clock.now()
    clock.wait(stop, 60)
    assert clock.now() - before < 5


def test_scheduler_with_real_threads() -> None:
    stop = threading.Event()
    calls: list[float] = []

    def run(timeout: float) -> bool:
        calls.append(timeout)
        stop.set()
        return True

    Scheduler([Job("j", 60, 10, run, jitter=0)]).run(stop)
    assert calls == [10]


def test_continuous_job_does_not_clamp_sleep_or_timeout() -> None:
    clock = FakeClock(until=120)
    stuck = Stuck()
    timeouts: list[str] = []

    def spawn(name: str, target: Callable[[], None]) -> scheduler.Running:
        return stuck

    sched = Scheduler(
        [Job("passive", interval=60, timeout=math.inf, run=lambda timeout: True, jitter=0.0)],
        clock=clock,
        spawn=spawn,
        on_timeout=lambda job: timeouts.append(job.name),
        random_fraction=lambda: 0.0,
    )
    sched.run(threading.Event())
    assert timeouts == []
    assert clock.waits == [scheduler.MAX_SLEEP] * 4


def _wall_clock(clock: FakeClock) -> Callable[[], datetime]:
    origin = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    return lambda: origin + timedelta(seconds=clock.time - 1000.0)


def test_on_state_change_fires_only_on_transitions() -> None:
    clock = FakeClock()
    alive = [True]

    class Controllable:
        def is_alive(self) -> bool:
            return alive[0]

        def join(self, timeout: float | None = None) -> None:
            pass

    def spawn(name: str, target: Callable[[], None]) -> scheduler.Running:
        target()
        return Controllable()

    emitted: list[list[JobSnapshot]] = []
    sched = Scheduler(
        [Job("j", interval=60, timeout=30, run=lambda timeout: True, jitter=0.0)],
        clock=clock,
        wall_clock=_wall_clock(clock),
        spawn=spawn,
        on_state_change=lambda snaps: emitted.append(list(snaps)),
        random_fraction=lambda: 0.0,
    )
    # Step 1: starts job -> emits running=True.
    sched.step()
    assert len(emitted) == 1
    assert emitted[0][0].running is True
    assert emitted[0][0].next_due is None

    # Several poll ticks while running -> no state change, no extra emissions.
    for _ in range(5):
        clock.time += 1.0
        sched.step()
    assert len(emitted) == 1

    # Job finishes -> emits running=False with wall-clock next_due.
    alive[0] = False
    clock.time += 1.0
    sched.step()
    assert len(emitted) == 2
    assert emitted[1][0].running is False
    assert emitted[1][0].next_due == _wall_clock(clock)() + timedelta(seconds=60)

    # Idle ticks before next_due -> no extra emissions.
    for _ in range(5):
        clock.time += 5.0
        sched.step()
    assert len(emitted) == 2


def test_trigger_now_runs_idle_and_backing_off_jobs() -> None:
    clock = FakeClock()
    rec = Recorder(clock, [False, False, True])
    sched = Scheduler(
        [Job("j", interval=60, timeout=10, run=rec, jitter=0.0, max_backoff=240)],
        clock=clock,
        wall_clock=_wall_clock(clock),
        spawn=spawn_inline,
        random_fraction=lambda: 0.0,
    )
    # t=0: first failure -> next_due at t=60.
    sched.step()
    assert rec.times == [0]
    assert sched.state("j").failures == 1

    # Trigger early at t=10 -> second failure -> backing off (120s).
    clock.time += 10
    assert sched.trigger_now("j") is True
    sched.step()
    assert rec.times == [0, 10]
    assert sched.state("j").failures == 2
    assert sched.state("j").backoff_seconds == 120.0
    assert sched.state("j").next_due == clock.time + 120

    # Trigger while backing off at t=20 -> succeeds -> resets failures and backoff.
    clock.time += 10
    assert sched.trigger_now("j") is True
    sched.step()
    assert rec.times == [0, 10, 20]
    assert sched.state("j").failures == 0
    assert sched.state("j").backoff_seconds == 0.0
    assert sched.state("j").next_due == clock.time + 60


def test_trigger_now_ignores_running_continuous_and_unknown_jobs() -> None:
    clock = FakeClock()
    stuck = Stuck()
    sched = Scheduler(
        [
            Job("busy", interval=60, timeout=30, run=lambda timeout: True, jitter=0.0),
            Job("passive", interval=60, timeout=math.inf, run=lambda timeout: True, jitter=0.0),
        ],
        clock=clock,
        wall_clock=_wall_clock(clock),
        spawn=lambda name, target: stuck,
        random_fraction=lambda: 0.0,
    )
    # Before first step, continuous job is not yet running, but still rejected.
    assert sched.trigger_now("passive") is False
    assert sched.trigger_now("does-not-exist") is False

    # Start both jobs.
    sched.step()
    assert sched.trigger_now("busy") is False
    assert sched.trigger_now("passive") is False


def test_request_poll_interval_clamps_idle_sleep() -> None:
    clock = FakeClock(until=10)
    sched = Scheduler(
        [Job("j", interval=600, timeout=10, run=Recorder(clock), jitter=0.0)],
        clock=clock,
        wall_clock=_wall_clock(clock),
        spawn=spawn_inline,
        random_fraction=lambda: 0.0,
        request_poll_interval=2.0,
    )
    sched.run(threading.Event())
    assert clock.waits == [2.0] * 5


def test_shutdown_clears_running_and_emits_snapshot() -> None:
    clock = FakeClock(until=5)
    emitted: list[list[JobSnapshot]] = []
    sched = Scheduler(
        [Job("passive", interval=60, timeout=math.inf, run=lambda timeout: True, jitter=0.0)],
        clock=clock,
        wall_clock=_wall_clock(clock),
        spawn=lambda name, target: Stuck(),
        on_state_change=lambda snaps: emitted.append(list(snaps)),
        random_fraction=lambda: 0.0,
    )
    sched.run(threading.Event())
    assert emitted[0][0].running is True
    assert emitted[-1][0].running is False


def test_failing_on_state_change_retries_on_next_step(caplog: pytest.LogCaptureFixture) -> None:
    clock = FakeClock()
    calls = 0

    def flaky(snaps: Sequence[JobSnapshot]) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("database is locked")

    sched = Scheduler(
        [Job("j", interval=60, timeout=10, run=Recorder(clock), jitter=0.0)],
        clock=clock,
        wall_clock=_wall_clock(clock),
        spawn=spawn_inline,
        on_state_change=flaky,
        random_fraction=lambda: 0.0,
    )
    sched.step()
    assert "Reporting scheduler state change failed" in caplog.text
    # Next step retries because the first emission did not succeed.
    clock.time += 1.0
    sched.step()
    assert calls == 2
    # Subsequent step with no further transition does not emit again.
    clock.time += 1.0
    sched.step()
    assert calls == 2
