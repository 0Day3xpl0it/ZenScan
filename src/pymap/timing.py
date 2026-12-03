"""Timing templates, RTT estimation and rate limiting."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass


@dataclass
class TimingProfile:
    name: str
    concurrency: int
    initial_timeout: float
    min_timeout: float
    max_timeout: float
    max_retries: int
    scan_delay: float
    host_parallelism: int = 64


TIMING_PROFILES: dict[int, TimingProfile] = {
    0: TimingProfile("paranoid", concurrency=1, initial_timeout=5.0, min_timeout=1.0, max_timeout=10.0, max_retries=2, scan_delay=300.0, host_parallelism=1),
    1: TimingProfile("sneaky", concurrency=5, initial_timeout=3.0, min_timeout=0.5, max_timeout=5.0, max_retries=2, scan_delay=15.0, host_parallelism=2),
    2: TimingProfile("polite", concurrency=25, initial_timeout=2.0, min_timeout=0.3, max_timeout=4.0, max_retries=2, scan_delay=0.4, host_parallelism=8),
    3: TimingProfile("normal", concurrency=200, initial_timeout=1.5, min_timeout=0.15, max_timeout=3.0, max_retries=1, scan_delay=0.0),
    4: TimingProfile("aggressive", concurrency=500, initial_timeout=0.75, min_timeout=0.1, max_timeout=1.5, max_retries=1, scan_delay=0.0),
    5: TimingProfile("insane", concurrency=1000, initial_timeout=0.35, min_timeout=0.05, max_timeout=0.75, max_retries=0, scan_delay=0.0),
}


class AdaptiveRTT:
    """RFC 6298 / nmap-inspired EWMA RTT estimator for dynamic probe timeouts."""

    def __init__(self, profile: TimingProfile) -> None:
        self.profile = profile
        self.srtt: float | None = None
        self.rttvar: float = 0.0

    def update(self, rtt: float) -> None:
        if self.srtt is None:
            self.srtt = rtt
            self.rttvar = rtt / 2.0
        else:
            alpha = 0.125
            beta = 0.25
            self.rttvar = (1.0 - beta) * self.rttvar + beta * abs(self.srtt - rtt)
            self.srtt = (1.0 - alpha) * self.srtt + alpha * rtt

    @property
    def timeout(self) -> float:
        if self.srtt is None:
            return self.profile.initial_timeout
        rto = self.srtt + max(0.05, 4.0 * self.rttvar)
        return max(self.profile.min_timeout, min(self.profile.max_timeout, rto))


class TokenBucketRateLimiter:
    """Async token-bucket rate limiter supporting --min-rate / --max-rate."""

    def __init__(self, max_rate: float | None = None) -> None:
        self.max_rate = max_rate
        self.tokens = max_rate or 0.0
        self.last = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        if not self.max_rate or self.max_rate <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self.last
            self.last = now
            self.tokens = min(self.max_rate, self.tokens + elapsed * self.max_rate)
            if self.tokens < 1.0:
                wait = (1.0 - self.tokens) / self.max_rate
                await asyncio.sleep(wait)
                self.tokens = 0.0
                self.last = time.monotonic()
            else:
                self.tokens -= 1.0
