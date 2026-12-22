"""Bounded soak and recovery testing primitives."""

from __future__ import annotations

from dataclasses import dataclass
import statistics
import threading
import time
from typing import Callable, Iterable, Optional


@dataclass(frozen=True)
class RecoverySnapshot:
    timestamp: float
    heartbeat_received: bool
    sdo_responsive: bool
    pdo_responsive: bool
    bus_active: bool

    def recovered(self) -> bool:
        return (
            self.heartbeat_received
            and self.sdo_responsive
            and self.pdo_responsive
            and self.bus_active
        )

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "heartbeat_received": self.heartbeat_received,
            "sdo_responsive": self.sdo_responsive,
            "pdo_responsive": self.pdo_responsive,
            "bus_active": self.bus_active,
            "recovered": self.recovered(),
        }


@dataclass
class SoakResult:
    duration_seconds: float
    iterations: int
    frames_sent: int
    exceptions: int
    latency_ms: list[float]
    recovery: list[RecoverySnapshot]
    stopped: bool = False

    def summary(self) -> dict:
        latencies = list(self.latency_ms)
        return {
            "duration_seconds": self.duration_seconds,
            "iterations": self.iterations,
            "frames_sent": self.frames_sent,
            "exceptions": self.exceptions,
            "latency_count": len(latencies),
            "latency_min_ms": min(latencies) if latencies else None,
            "latency_max_ms": max(latencies) if latencies else None,
            "latency_mean_ms": statistics.mean(latencies) if latencies else None,
            "latency_median_ms": statistics.median(latencies) if latencies else None,
            "recovery_checks": [snapshot.to_dict() for snapshot in self.recovery],
            "recovered": bool(self.recovery) and all(
                snapshot.recovered() for snapshot in self.recovery
            ),
            "stopped": self.stopped,
        }


class SoakRunner:
    """Run a bounded stress/recovery loop without long-lived background threads."""

    def __init__(
        self,
        duration_seconds: float = 60.0,
        max_iterations: int = 1000,
        recovery_interval_seconds: float = 5.0,
    ) -> None:
        if duration_seconds <= 0:
            raise ValueError("duration_seconds must be positive")
        if max_iterations <= 0:
            raise ValueError("max_iterations must be positive")
        if recovery_interval_seconds <= 0:
            raise ValueError("recovery_interval_seconds must be positive")
        self.duration_seconds = duration_seconds
        self.max_iterations = max_iterations
        self.recovery_interval_seconds = recovery_interval_seconds
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def reset(self) -> None:
        self._stop_event.clear()

    def run(
        self,
        stress_action: Callable[[int], int],
        recovery_probe: Callable[[], RecoverySnapshot],
    ) -> SoakResult:
        started = time.monotonic()
        next_recovery = started + self.recovery_interval_seconds
        iterations = 0
        frames_sent = 0
        exceptions = 0
        latency_ms: list[float] = []
        recovery: list[RecoverySnapshot] = []

        try:
            recovery.append(recovery_probe())
        except Exception:
            exceptions += 1
            recovery.append(
                RecoverySnapshot(
                    timestamp=time.time(),
                    heartbeat_received=False,
                    sdo_responsive=False,
                    pdo_responsive=False,
                    bus_active=False,
                )
            )

        while not self._stop_event.is_set():
            elapsed = time.monotonic() - started
            if elapsed >= self.duration_seconds or iterations >= self.max_iterations:
                break

            operation_started = time.monotonic()
            try:
                sent = stress_action(iterations)
                if not isinstance(sent, int) or sent < 0:
                    raise ValueError("stress action must return a non-negative frame count")
                frames_sent += sent
            except Exception:
                exceptions += 1
            finally:
                latency_ms.append((time.monotonic() - operation_started) * 1000.0)
                iterations += 1

            now = time.monotonic()
            if now >= next_recovery:
                try:
                    snapshot = recovery_probe()
                    if not isinstance(snapshot, RecoverySnapshot):
                        raise TypeError("recovery probe must return RecoverySnapshot")
                    recovery.append(snapshot)
                except Exception:
                    exceptions += 1
                    recovery.append(
                        RecoverySnapshot(
                            timestamp=time.time(),
                            heartbeat_received=False,
                            sdo_responsive=False,
                            pdo_responsive=False,
                            bus_active=False,
                        )
                    )
                next_recovery = now + self.recovery_interval_seconds

        return SoakResult(
            duration_seconds=time.monotonic() - started,
            iterations=iterations,
            frames_sent=frames_sent,
            exceptions=exceptions,
            latency_ms=latency_ms,
            recovery=recovery,
            stopped=self._stop_event.is_set(),
        )


@dataclass(frozen=True)
class RegressionBaseline:
    name: str
    expected_frames: int
    maximum_exceptions: int
    require_recovery: bool = True

    def validate(self, result: SoakResult) -> dict:
        summary = result.summary()
        issues: list[str] = []
        if result.frames_sent < self.expected_frames:
            issues.append(
                f"frames_sent={result.frames_sent} below expected={self.expected_frames}"
            )
        if result.exceptions > self.maximum_exceptions:
            issues.append(
                f"exceptions={result.exceptions} above maximum={self.maximum_exceptions}"
            )
        if self.require_recovery and not summary["recovered"] and result.recovery:
            issues.append("device did not recover in all recovery probes")
        if result.recovery and not summary["recovered"]:
            issues.append("one or more recovery checks failed")

        return {
            "name": self.name,
            "status": "pass" if not issues else "fail",
            "issues": issues,
            "summary": summary,
        }
