"""Bus capture, timing, and evidence primitives for CANopen monitoring."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
import statistics
import threading
import time
from typing import Deque, Dict, Optional

import can


@dataclass(frozen=True)
class CapturedFrame:
    timestamp: float
    arbitration_id: int
    data: bytes
    direction: str
    is_extended_id: bool = False
    is_fd: bool = False
    is_error_frame: bool = False
    is_remote_frame: bool = False
    channel: Optional[str] = None

    def to_dict(self) -> Dict:
        return {
            "timestamp": self.timestamp,
            "arbitration_id": f"0x{self.arbitration_id:X}",
            "data": self.data.hex(),
            "direction": self.direction,
            "is_extended_id": self.is_extended_id,
            "is_fd": self.is_fd,
            "is_error_frame": self.is_error_frame,
            "is_remote_frame": self.is_remote_frame,
            "channel": self.channel,
        }


@dataclass
class TimingStatistics:
    count: int = 0
    minimum_ms: Optional[float] = None
    maximum_ms: Optional[float] = None
    mean_ms: Optional[float] = None
    last_timestamp: Optional[float] = None

    def record(self, timestamp: float) -> None:
        if self.last_timestamp is None:
            self.last_timestamp = timestamp
            self.count = 1
            return

        interval = max(0.0, (timestamp - self.last_timestamp) * 1000.0)
        self.last_timestamp = timestamp
        self.count += 1

        if self.minimum_ms is None:
            self.minimum_ms = interval
        else:
            self.minimum_ms = min(self.minimum_ms, interval)
        if self.maximum_ms is None:
            self.maximum_ms = interval
        else:
            self.maximum_ms = max(self.maximum_ms, interval)

        existing_mean = self.mean_ms or 0.0
        self.mean_ms = existing_mean + (interval - existing_mean) / self.count


class EvidenceCapture:
    """Thread-safe CAN frame capture with per-COB-ID timing observations."""

    def __init__(self, max_frames: int = 100000) -> None:
        if max_frames < 1:
            raise ValueError("max_frames must be at least 1")
        self.max_frames = max_frames
        self._frames: Deque[CapturedFrame] = deque(maxlen=max_frames)
        self._timing: Dict[int, TimingStatistics] = {}
        self._timing_samples: Dict[int, Deque[float]] = defaultdict(
            lambda: deque(maxlen=1000)
        )
        self._bus_state_changes: list[Dict] = []
        self._lock = threading.RLock()
        self._started_at = time.time()
        self._stopped_at: Optional[float] = None

    def record_message(
        self,
        message: can.Message,
        direction: str = "rx",
        timestamp: Optional[float] = None,
        channel: Optional[str] = None,
    ) -> CapturedFrame:
        if direction not in ("rx", "tx"):
            raise ValueError("direction must be 'rx' or 'tx'")
        observed_at = timestamp if timestamp is not None else time.time()
        captured = CapturedFrame(
            timestamp=observed_at,
            arbitration_id=int(message.arbitration_id),
            data=bytes(message.data),
            direction=direction,
            is_extended_id=bool(message.is_extended_id),
            is_fd=bool(message.is_fd),
            is_error_frame=bool(message.is_error_frame),
            is_remote_frame=bool(message.is_remote_frame),
            channel=channel,
        )

        with self._lock:
            self._frames.append(captured)
            if not captured.is_error_frame:
                timing = self._timing.setdefault(
                    captured.arbitration_id,
                    TimingStatistics(),
                )
                previous = timing.last_timestamp
                timing.record(observed_at)
                if previous is not None:
                    interval = max(0.0, (observed_at - previous) * 1000.0)
                    self._timing_samples[captured.arbitration_id].append(interval)

        return captured

    def record_tx(self, message: can.Message, **kwargs) -> CapturedFrame:
        return self.record_message(message, direction="tx", **kwargs)

    def record_rx(self, message: can.Message, **kwargs) -> CapturedFrame:
        return self.record_message(message, direction="rx", **kwargs)

    def record_bus_state(
        self,
        state: object,
        timestamp: Optional[float] = None,
    ) -> None:
        observed_at = timestamp if timestamp is not None else time.time()
        with self._lock:
            self._bus_state_changes.append({
                "timestamp": observed_at,
                "state": str(state),
            })

    def stop(self) -> None:
        with self._lock:
            self._stopped_at = time.time()

    def frames(self) -> list[Dict]:
        with self._lock:
            return [frame.to_dict() for frame in self._frames]

    def timing(self) -> Dict[str, Dict]:
        with self._lock:
            output: Dict[str, Dict] = {}
            for arbitration_id, timing in self._timing.items():
                samples = list(self._timing_samples[arbitration_id])
                median = statistics.median(samples) if samples else None
                jitter = statistics.pstdev(samples) if len(samples) > 1 else None
                output[f"0x{arbitration_id:X}"] = {
                    "count": timing.count,
                    "minimum_ms": timing.minimum_ms,
                    "maximum_ms": timing.maximum_ms,
                    "mean_ms": timing.mean_ms,
                    "median_ms": median,
                    "jitter_ms": jitter,
                }
            return output

    def summary(self) -> Dict:
        with self._lock:
            stop = self._stopped_at or time.time()
            return {
                "started_at": self._started_at,
                "stopped_at": self._stopped_at,
                "duration_seconds": max(0.0, stop - self._started_at),
                "frame_count": len(self._frames),
                "bus_state_changes": list(self._bus_state_changes),
                "timing": self.timing(),
            }
