import asyncio
import time

import pytest

from zenscan.timing import TIMING_PROFILES, AdaptiveRTT, TokenBucketRateLimiter


def test_rtt_estimator():
    rtt = AdaptiveRTT(TIMING_PROFILES[3])
    assert rtt.timeout == 1.5
    rtt.update(0.2)
    assert (rtt.srtt, rtt.rttvar) == (0.2, 0.1)
    assert rtt.timeout == pytest.approx(0.6)
    rtt.update(100)
    assert rtt.timeout == 3.0


def test_rtt_floor():
    rtt = AdaptiveRTT(TIMING_PROFILES[3])
    rtt.update(0.001)
    assert rtt.timeout == 0.15


def test_rate_limiter_paces():
    async def go():
        limiter = TokenBucketRateLimiter(20)
        start = time.monotonic()
        for _ in range(30):
            await limiter.acquire()
        return time.monotonic() - start

    assert 0.35 <= asyncio.run(go()) < 2.0
