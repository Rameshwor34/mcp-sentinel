"""Bounded round-robin scheduling and offline capacity experiments."""

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
import heapq


@dataclass
class Job:
    id: str
    session: str
    tool: str
    arrival: int
    duration: int
    size: int
    deadline: int
    interactive: bool = False
    body: dict = field(default_factory=dict, repr=False)


class Scheduler:
    def __init__(self, config):
        self.limit = config.get("concurrency", 4)
        self.limits = config.get("tools", {})
        self.cap = config.get("queue_bytes", 1048576)
        self.reserve = config.get("reserve", 0)
        self.quiet = config.get("quiet_hours", [])
        self.rate = config.get("per_second")
        if (
            any(
                type(x) is not int or x < 1
                for x in [self.cap, self.limit, *self.limits.values()]
            )
            or type(self.reserve) is not int
            or not isinstance(self.quiet, list)
            or any(type(hour) is not int or not 0 <= hour < 24 for hour in self.quiet)
            or not 0 <= self.reserve < self.limit
            or (self.rate is not None and self.rate < 1)
        ):
            raise ValueError("invalid capacity")
        self.queue = defaultdict(deque)
        self.turns = deque()
        self.running = {}
        self.pending = {}
        self.bytes = 0
        self.used = Counter()
        self.window = deque()
        self.rejections = []
        self.waits = []
        self.starved = set()
        self.threshold = config.get("starvation_ms", 1000)

    def submit(self, job):
        if (
            job.size < 1
            or job.duration < 0
            or job.arrival < 0
            or job.id in self.pending
            or job.id in self.running
        ):
            raise ValueError("invalid job")
        if job.size + self.bytes > self.cap:
            self.rejections.append(
                dict(
                    id=job.id,
                    reason="queue bytes",
                    needed=job.size,
                    available=self.cap - self.bytes,
                )
            )
            return False
        if not self.queue[job.session]:
            self.turns.append(job.session)
        self.queue[job.session].append(job)
        self.pending[job.id] = job
        self.bytes += job.size
        return True

    def remove(self, key, reason=None):
        job = self.pending.pop(key, None)
        if job is None:
            return False
        self.bytes -= job.size
        self.queue[job.session].remove(job)
        if not self.queue[job.session]:
            del self.queue[job.session]
            self.turns.remove(job.session)
        if reason:
            self.rejections.append(dict(id=key, reason=reason))
        return True

    def status(self, now):
        while self.window and self.window[0] + 1000 <= now:
            self.window.popleft()
        return dict(
            bytes=self.bytes,
            waiting={k: now - j.arrival for k, j in self.pending.items()},
            replenishes=self.window[0] + 1000
            if self.rate and len(self.window) >= self.rate
            else None,
            running=list(self.running),
            consumption=dict(self.used),
        )

    def take(self, now, hour):
        for key, job in list(self.pending.items()):
            if now >= job.deadline:
                self.remove(key, "deadline")
            elif now - job.arrival >= self.threshold:
                self.starved.add(job.session)
        limit = max(1, self.limit // 2) if hour in self.quiet else self.limit
        if len(self.running) >= limit or self.status(now)["replenishes"] is not None:
            return None
        counts = Counter(j.tool for j in self.running.values())
        for _ in range(len(self.turns)):
            session = self.turns[0]
            self.turns.rotate(-1)
            for job in self.queue[session]:
                if not job.interactive and len(self.running) >= max(
                    1, limit - self.reserve
                ):
                    continue
                if counts[job.tool] >= self.limits.get(job.tool, self.limit):
                    continue
                self.remove(job.id)
                self.waits.append(now - job.arrival)
                self.running[job.id] = job
                self.window.append(now)
                self.used[job.tool] += 1
                return job
        return None


def fixture():
    return dict(
        policies={
            "baseline": {"concurrency": 2},
            "limited": {
                "concurrency": 3,
                "tools": {"read": 1},
                "reserve": 1,
                "per_second": 4,
            },
        },
        jobs=[
            dict(
                id=str(i),
                session=str(i % 3),
                tool="read" if i % 2 else "inspect",
                arrival=i * 20,
                duration=150,
                size=256,
                deadline=2000,
                interactive=i == 5,
            )
            for i in range(10)
        ],
    )


def simulate(spec, config):
    scheduler = Scheduler(config)
    events = []
    jobs = {}
    for raw in spec["jobs"]:
        job = Job(**raw)
        if job.id in jobs or type(job.id) is not str:
            raise ValueError("duplicate ID")
        jobs[job.id] = job
        heapq.heappush(events, (job.arrival, 1, job.id))
    for key, ms in spec.get("cancel", {}).items():
        heapq.heappush(events, (ms, 2, key))
    if not events:
        raise ValueError("empty schedule")
    now = start = events[0][0]
    timeline, starts, slow = [], [], []
    completed = 0
    while events or scheduler.pending:
        while events and events[0][0] == now:
            _, kind, key = heapq.heappop(events)
            if kind == 0:
                scheduler.running.pop(key)
                completed += 1
            elif kind == 1:
                scheduler.submit(jobs[key])
            else:
                scheduler.remove(key, "cancelled")
        while job := scheduler.take(
            now, (now // 3600000 + spec.get("start_hour", 0)) % 24
        ):
            deadline_remaining = job.deadline - now
            starts.append(
                dict(
                    id=job.id,
                    start=now,
                    wait=now - job.arrival,
                    remaining=deadline_remaining,
                )
            )
            if job.duration > config.get("slow_ms", 500):
                slow.append(job.id)
            heapq.heappush(events, (now + job.duration, 0, job.id))
        stats = scheduler.status(now)
        timeline.append(dict(ms=now, **stats))
        candidates = [
            e
            for e in (
                events[0][0] if events else None,
                stats["replenishes"] if scheduler.pending else None,
            )
            if e is not None
        ]
        if scheduler.pending:
            candidates.append(min(j.deadline for j in scheduler.pending.values()))
        if not candidates:
            break
        now = min(candidates)
    bursts = Counter(j.arrival // 1000 for j in jobs.values())
    retry = []
    delays = []
    attempts = config.get("attempts", 3)
    base = config.get("backoff_ms", 100)
    if (
        type(attempts) is not int
        or not 1 <= attempts <= 10
        or type(base) is not int
        or base < 0
    ):
        raise ValueError(
            "expected 1 to 10 attempts and nonnegative millisecond backoff"
        )
    elapsed = 0
    for n in range(attempts):
        delay = base * 2 ** (n - 1) if n else 0
        elapsed += delay
        retry.append(elapsed)
        delays.append(
            dict(
                attempt=n + 1,
                delay_ms=delay,
                total_ms=elapsed,
                bar="#" * (2 ** min(n - 1, 5) if delay else 0),
            )
        )
    return dict(
        starts=starts,
        completed=completed,
        elapsed_ms=now - start,
        throughput=1000 * completed / max(1, now - start),
        peak_bytes=max(row["bytes"] for row in timeline),
        timeline=timeline,
        rejected=scheduler.rejections,
        slow=slow,
        starved=sorted(scheduler.starved),
        bursts=[
            dict(second=k, count=v, bar="#" * min(v, 60))
            for k, v in sorted(bursts.items())
        ],
        retry_ms=retry,
        backoff=delays,
        retry_eligibility={
            k: "declared idempotent"
            if k in spec.get("idempotent", [])
            else "no retry without idempotence"
            for k in sorted({j.tool for j in jobs.values()})
        },
    )
