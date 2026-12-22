"""Safety and state primitives shared by CANopen test engines."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import threading
import time
from typing import Any, Dict, Iterable, Optional, Set

import can


class ExecutionMode(str, Enum):
    """Controls how much of a test may interact with the network."""

    PASSIVE = "passive"
    READ_ONLY = "read_only"
    WRITE = "write"
    DESTRUCTIVE = "destructive"


@dataclass(frozen=True)
class SafetyPolicy:
    """Explicit authorization required before a protocol session is active."""

    mode: ExecutionMode = ExecutionMode.READ_ONLY
    authorized_nodes: frozenset[int] = frozenset()
    max_frames: int = 10000
    allow_extended_ids: bool = False
    allow_reset: bool = False
    allow_pdo_write: bool = False
    allow_lss_configuration: bool = False
    require_user_confirmation: bool = False

    def __post_init__(self) -> None:
        if self.max_frames < 1:
            raise ValueError("max_frames must be at least 1")
        for node_id in self.authorized_nodes:
            if not isinstance(node_id, int) or not 1 <= node_id <= 127:
                raise ValueError(f"invalid authorized node ID: {node_id}")


@dataclass
class FrameRecord:
    """One reproducible frame/event emitted by a test operation."""

    timestamp: float
    operation: str
    arbitration_id: int
    data: bytes
    is_extended_id: bool = False
    is_fd: bool = False
    sent: bool = True
    node_id: Optional[int] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "operation": self.operation,
            "arbitration_id": f"0x{self.arbitration_id:X}",
            "data": self.data.hex(),
            "is_extended_id": self.is_extended_id,
            "is_fd": self.is_fd,
            "sent": self.sent,
            "node_id": self.node_id,
            "metadata": dict(self.metadata),
        }


class ProtocolSession:
    """Tracks authorization, frame quotas, snapshots, and emergency stop state."""

    def __init__(
        self,
        policy: Optional[SafetyPolicy] = None,
        bus: Optional[Any] = None,
    ) -> None:
        self.policy = policy or SafetyPolicy()
        self.bus = bus
        self._lock = threading.RLock()
        self._frame_count = 0
        self._stopped = False
        self._active_operations: Set[str] = set()
        self._frames: list[FrameRecord] = []
        self._node_states: Dict[int, Any] = {}
        self._od_snapshots: Dict[int, Dict[Any, Any]] = {}
        self._rollback_actions: list[Any] = []

    @property
    def frame_count(self) -> int:
        with self._lock:
            return self._frame_count

    @property
    def stopped(self) -> bool:
        with self._lock:
            return self._stopped

    @property
    def active_operations(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._active_operations)

    def authorize_nodes(self, node_ids: Iterable[int]) -> None:
        """Extend the explicit target allowlist."""
        nodes = frozenset(node_ids)
        for node_id in nodes:
            if not isinstance(node_id, int) or not 1 <= node_id <= 127:
                raise ValueError(f"invalid authorized node ID: {node_id}")
        object.__setattr__(self.policy, "authorized_nodes", self.policy.authorized_nodes | nodes)

    def snapshot_node_state(self, node_id: int, state: Any) -> None:
        with self._lock:
            self._node_states.setdefault(node_id, state)

    def snapshot_od(self, node_id: int, objects: Dict[Any, Any]) -> None:
        import copy

        with self._lock:
            self._od_snapshots.setdefault(node_id, copy.deepcopy(objects))

    def add_rollback_action(self, action: Any) -> None:
        if not callable(action):
            raise TypeError("rollback action must be callable")
        with self._lock:
            self._rollback_actions.append(action)

    def begin_operation(
        self,
        operation: str,
        node_id: Optional[int] = None,
        requires_write: bool = False,
    ) -> None:
        with self._lock:
            if self._stopped:
                raise RuntimeError("protocol session is stopped")
            if not isinstance(operation, str) or not operation.strip():
                raise ValueError("operation name is required")
            if node_id is not None:
                if not isinstance(node_id, int) or not 1 <= node_id <= 127:
                    raise ValueError(f"invalid target node ID: {node_id}")
                if node_id not in self.policy.authorized_nodes:
                    raise PermissionError(
                        f"node {node_id} is not in the target authorization allowlist"
                    )
            if requires_write and self.policy.mode not in (
                ExecutionMode.WRITE,
                ExecutionMode.DESTRUCTIVE,
            ):
                raise PermissionError(
                    f"operation '{operation}' requires write authorization"
                )
            self._active_operations.add(operation)

    def end_operation(self, operation: str) -> None:
        with self._lock:
            self._active_operations.discard(operation)

    def emergency_stop(self) -> None:
        with self._lock:
            self._stopped = True

    def reset_stop(self) -> None:
        with self._lock:
            self._stopped = False

    def validate_frame(
        self,
        frame: can.Message,
        *,
        operation: str,
        node_id: Optional[int] = None,
        is_write: bool = False,
        is_reset: bool = False,
        is_pdo_write: bool = False,
        is_lss_configuration: bool = False,
    ) -> None:
        with self._lock:
            if self._stopped:
                raise RuntimeError("protocol session is stopped")
            if self.policy.mode == ExecutionMode.PASSIVE:
                raise PermissionError("passive mode cannot transmit CAN frames")
            if node_id is not None and node_id not in self.policy.authorized_nodes:
                raise PermissionError(
                    f"node {node_id} is not in the target authorization allowlist"
                )
            if frame.is_extended_id and not self.policy.allow_extended_ids:
                raise PermissionError("29-bit CAN identifiers are not allowed")
            if frame.dlc > 8 and not frame.is_fd:
                raise ValueError("classic CAN frames cannot contain more than 8 bytes")
            if frame.is_fd and frame.dlc not in (0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64):
                raise ValueError(f"invalid CAN FD DLC/payload length: {frame.dlc}")
            if is_write and self.policy.mode not in (
                ExecutionMode.WRITE,
                ExecutionMode.DESTRUCTIVE,
            ):
                raise PermissionError(f"operation '{operation}' requires write authorization")
            if is_reset and not self.policy.allow_reset:
                raise PermissionError("reset operations require explicit reset authorization")
            if is_pdo_write and not self.policy.allow_pdo_write:
                raise PermissionError("PDO writes require explicit PDO authorization")
            if is_lss_configuration and not self.policy.allow_lss_configuration:
                raise PermissionError(
                    "LSS configuration requires explicit LSS authorization"
                )
            if self._frame_count >= self.policy.max_frames:
                raise PermissionError(
                    f"frame quota exhausted ({self.policy.max_frames} frames)"
                )

    def record_frame(
        self,
        frame: can.Message,
        *,
        operation: str,
        sent: bool,
        node_id: Optional[int] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> FrameRecord:
        with self._lock:
            record = FrameRecord(
                timestamp=time.time(),
                operation=operation,
                arbitration_id=frame.arbitration_id,
                data=bytes(frame.data),
                is_extended_id=frame.is_extended_id,
                is_fd=frame.is_fd,
                sent=sent,
                node_id=node_id,
                metadata=dict(metadata or {}),
            )
            self._frames.append(record)
            if sent:
                self._frame_count += 1
            return record

    def send(
        self,
        frame: can.Message,
        *,
        operation: str,
        node_id: Optional[int] = None,
        timeout: float = 1.0,
        is_write: bool = False,
        is_reset: bool = False,
        is_pdo_write: bool = False,
        is_lss_configuration: bool = False,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> FrameRecord:
        self.validate_frame(
            frame,
            operation=operation,
            node_id=node_id,
            is_write=is_write,
            is_reset=is_reset,
            is_pdo_write=is_pdo_write,
            is_lss_configuration=is_lss_configuration,
        )
        if self.bus is None:
            raise RuntimeError("protocol session has no CAN bus")
        self.bus.send(frame, timeout=timeout)
        return self.record_frame(
            frame,
            operation=operation,
            sent=True,
            node_id=node_id,
            metadata=metadata,
        )

    def record_dry_run(
        self,
        frame: can.Message,
        *,
        operation: str,
        node_id: Optional[int] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> FrameRecord:
        with self._lock:
            if self._stopped:
                raise RuntimeError("protocol session is stopped")
            if (
                self.policy.mode != ExecutionMode.PASSIVE
                and node_id is not None
                and node_id not in self.policy.authorized_nodes
            ):
                raise PermissionError(
                    f"node {node_id} is not in the target authorization allowlist"
                )
            if frame.is_extended_id and not self.policy.allow_extended_ids:
                raise PermissionError("29-bit CAN identifiers are not allowed")
            if frame.dlc > 8 and not frame.is_fd:
                raise ValueError("classic CAN frames cannot contain more than 8 bytes")
            if frame.is_fd and frame.dlc not in (0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64):
                raise ValueError(f"invalid CAN FD DLC/payload length: {frame.dlc}")
        return self.record_frame(
            frame,
            operation=operation,
            sent=False,
            node_id=node_id,
            metadata=metadata,
        )

    def rollback(self) -> list[Any]:
        """Execute registered rollback actions in reverse order."""
        errors: list[Any] = []
        with self._lock:
            actions = list(reversed(self._rollback_actions))
        for action in actions:
            try:
                action()
            except Exception as exc:
                errors.append(exc)
        return errors

    def export_records(self) -> list[Dict[str, Any]]:
        with self._lock:
            return [record.to_dict() for record in self._frames]


class SafetyBusAdapter:
    """Route an existing fuzzer's bus.send() calls through a ProtocolSession."""

    def __init__(self, bus: Any, session: ProtocolSession) -> None:
        if bus is None:
            raise ValueError("bus is required")
        self.bus = bus
        self.session = session

    def send(self, frame: can.Message, timeout: Optional[float] = None) -> FrameRecord:
        if not isinstance(frame, can.Message):
            raise ValueError("frame must be a python-can Message")

        node_id = None
        if 0x600 <= frame.arbitration_id <= 0x67F:
            node_id = frame.arbitration_id - 0x600
        elif 0x701 <= frame.arbitration_id <= 0x77F:
            node_id = frame.arbitration_id - 0x700

        data = bytes(frame.data)
        is_write = False
        is_reset = False
        is_pdo_write = False
        is_lss_configuration = False

        if 0x600 <= frame.arbitration_id <= 0x67F:
            is_write = bool(data) and data[0] not in (0x40, 0x80)
        elif 0x200 <= frame.arbitration_id <= 0x51F:
            is_pdo_write = True
            is_write = True
        elif frame.arbitration_id == 0x000 and len(data) >= 1:
            is_reset = data[0] in (129, 130)
            is_write = is_reset
        elif frame.arbitration_id in (0x7E4, 0x7E5) and data:
            is_lss_configuration = data[0] in (0x11, 0x13, 0x15, 0x17)
            is_write = is_lss_configuration

        if self.session.policy.mode == ExecutionMode.PASSIVE:
            return self.session.record_dry_run(
                frame,
                operation="fuzzer_send",
                node_id=node_id,
                metadata={"safety_adapter": "passive"},
            )

        return self.session.send(
            frame,
            operation="fuzzer_send",
            node_id=node_id,
            timeout=timeout or 1.0,
            is_write=is_write,
            is_reset=is_reset,
            is_pdo_write=is_pdo_write,
            is_lss_configuration=is_lss_configuration,
        )
