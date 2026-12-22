"""Hardware-in-the-loop safety gates and lab validation descriptors."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Optional

import can

from ..monitoring.evidence import EvidenceCapture


@dataclass(frozen=True)
class HardwareLabProfile:
    name: str
    isolated_network: bool
    authorized_hardware: tuple[str, ...]
    operator_present: bool
    emergency_stop_verified: bool
    recovery_procedure_verified: bool

    def validate(self) -> list[str]:
        issues: list[str] = []
        if not self.isolated_network:
            issues.append("Hardware must be isolated from production networks")
        if not self.authorized_hardware:
            issues.append("At least one authorized hardware target is required")
        if not self.operator_present:
            issues.append("A qualified operator must be present")
        if not self.emergency_stop_verified:
            issues.append("Emergency-stop procedure is not verified")
        if not self.recovery_procedure_verified:
            issues.append("Recovery procedure is not verified")
        return issues


class HILGate:
    """Require explicit lab readiness before destructive HIL operations."""

    def __init__(self, profile: HardwareLabProfile) -> None:
        self.profile = profile
        self._accepted = False

    @property
    def accepted(self) -> bool:
        return self._accepted

    def authorize(self) -> None:
        issues = self.profile.validate()
        if issues:
            raise PermissionError("; ".join(issues))
        self._accepted = True

    def require_authorized_target(self, hardware_id: str) -> None:
        if not self._accepted:
            raise PermissionError("HIL gate is not authorized")
        if hardware_id not in self.profile.authorized_hardware:
            raise PermissionError(
                f"Hardware target '{hardware_id}' is not in the HIL allowlist"
            )


class VirtualCANHarness:
    """Dependency-light virtual-CAN harness for end-to-end protocol smoke tests."""

    def __init__(
        self,
        channel: str = "canopen-security-hil",
        bitrate: int = 250000,
        max_frames: int = 10000,
    ) -> None:
        if bitrate <= 0:
            raise ValueError("bitrate must be positive")
        self.channel = channel
        self.bitrate = bitrate
        self.capture = EvidenceCapture(max_frames=max_frames)
        self.bus: Optional[can.Bus] = None

    def open(self) -> "VirtualCANHarness":
        self.bus = can.Bus(
            interface="virtual",
            channel=self.channel,
            bitrate=self.bitrate,
            receive_own_messages=False,
        )
        return self

    def close(self) -> None:
        if self.bus is not None:
            self.capture.stop()
            self.bus.shutdown()
            self.bus = None

    def send(self, frame: can.Message) -> can.Message:
        if self.bus is None:
            raise RuntimeError("virtual CAN harness is not open")
        self.capture.record_tx(frame)
        self.bus.send(frame)
        return frame

    def receive(self, timeout: float = 0.1) -> Optional[can.Message]:
        if self.bus is None:
            raise RuntimeError("virtual CAN harness is not open")
        if timeout < 0:
            raise ValueError("timeout must be non-negative")
        frame = self.bus.recv(timeout=timeout)
        if frame is not None:
            self.capture.record_rx(frame)
        return frame

    def exchange(
        self,
        frame: can.Message,
        timeout: float = 0.1,
    ) -> Optional[can.Message]:
        self.send(frame)
        return self.receive(timeout=timeout)

    def __enter__(self) -> "VirtualCANHarness":
        return self.open()

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
