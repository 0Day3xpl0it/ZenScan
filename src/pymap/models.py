"""Result data models."""

from __future__ import annotations

import time
from dataclasses import dataclass, field


@dataclass
class PortResult:
    port: int
    proto: str
    state: str  # open, closed, filtered, unfiltered, open|filtered
    reason: str
    service: str = "unknown"
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    banner: str = ""
    tls: bool = False
    rtt_ms: float | None = None
    ttl: int | None = None
    window: int | None = None
    scripts: dict[str, str] = field(default_factory=dict)

    @property
    def version_string(self) -> str:
        parts = [p for p in (self.product, self.version) if p]
        s = " ".join(parts)
        if self.extrainfo:
            s = f"{s} ({self.extrainfo})" if s else f"({self.extrainfo})"
        return s


@dataclass
class OSGuess:
    name: str
    accuracy: int
    evidence: str


@dataclass
class HostResult:
    target: str
    ip: str
    hostname: str = ""
    status: str = "up"
    status_reason: str = "user-set"
    latency_ms: float | None = None
    ports: list[PortResult] = field(default_factory=list)
    os_guesses: list[OSGuess] = field(default_factory=list)
    start_time: float = field(default_factory=time.time)
    end_time: float = 0.0
