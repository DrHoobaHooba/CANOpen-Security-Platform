import can
import pytest

from canopen_security_platform.core.protocol_session import (
    ExecutionMode,
    ProtocolSession,
    SafetyPolicy,
    SafetyBusAdapter,
)


class RecordingBus:
    def __init__(self):
        self.sent = []

    def send(self, frame, timeout=1.0):
        self.sent.append((frame, timeout))


def test_read_only_policy_rejects_write():
    session = ProtocolSession(
        SafetyPolicy(
            mode=ExecutionMode.READ_ONLY,
            authorized_nodes=frozenset({10}),
        )
    )
    frame = can.Message(arbitration_id=0x60A, data=b"\x00" * 8, is_extended_id=False)

    session.begin_operation("sdo_upload", node_id=10)
    session.validate_frame(frame, operation="sdo_upload", node_id=10)

    with pytest.raises(PermissionError):
        session.validate_frame(
            frame,
            operation="sdo_download",
            node_id=10,
            is_write=True,
        )


def test_write_policy_requires_node_allowlist():
    session = ProtocolSession(
        SafetyPolicy(
            mode=ExecutionMode.WRITE,
            authorized_nodes=frozenset({10}),
            allow_pdo_write=True,
        )
    )
    frame = can.Message(arbitration_id=0x60A, data=b"\x00" * 8, is_extended_id=False)

    with pytest.raises(PermissionError):
        session.begin_operation("pdo_write", node_id=11)

    session.begin_operation("pdo_write", node_id=10, requires_write=True)
    session.validate_frame(
        frame,
        operation="pdo_write",
        node_id=10,
        is_write=True,
        is_pdo_write=True,
    )


def test_explicit_reset_pdo_lss_authorization():
    policy = SafetyPolicy(
        mode=ExecutionMode.DESTRUCTIVE,
        authorized_nodes=frozenset({10}),
    )
    frame = can.Message(arbitration_id=0x80, data=b"\x00", is_extended_id=False)
    session = ProtocolSession(policy)

    with pytest.raises(PermissionError):
        session.validate_frame(
            frame,
            operation="nmt_reset",
            node_id=10,
            is_reset=True,
        )

    policy = SafetyPolicy(
        mode=ExecutionMode.DESTRUCTIVE,
        authorized_nodes=frozenset({10}),
        allow_reset=True,
        allow_pdo_write=True,
        allow_lss_configuration=True,
    )
    session = ProtocolSession(policy)
    session.validate_frame(
        frame,
        operation="nmt_reset",
        node_id=10,
        is_reset=True,
        is_pdo_write=True,
        is_lss_configuration=True,
    )


def test_dry_run_records_frame_without_sending():
    bus = RecordingBus()
    policy = SafetyPolicy(
        mode=ExecutionMode.PASSIVE,
        authorized_nodes=frozenset(),
    )
    session = ProtocolSession(policy, bus=bus)
    frame = can.Message(arbitration_id=0x080, data=b"\x01", is_extended_id=False)

    record = session.record_dry_run(
        frame,
        operation="sync_test",
        metadata={"strategy": "counter_overflow"},
    )

    assert bus.sent == []
    assert record.sent is False
    assert record.metadata["strategy"] == "counter_overflow"
    assert session.export_records()[0]["sent"] is False


def test_send_and_frame_quota():
    bus = RecordingBus()
    policy = SafetyPolicy(
        mode=ExecutionMode.WRITE,
        authorized_nodes=frozenset({10}),
        allow_pdo_write=True,
        max_frames=1,
    )
    session = ProtocolSession(policy, bus=bus)
    frame = can.Message(arbitration_id=0x20A, data=b"\x01\x02", is_extended_id=False)

    session.send(
        frame,
        operation="pdo_write",
        node_id=10,
        is_write=True,
        is_pdo_write=True,
    )
    assert len(bus.sent) == 1
    assert session.frame_count == 1

    with pytest.raises(PermissionError):
        session.send(
            frame,
            operation="pdo_write",
            node_id=10,
            is_write=True,
            is_pdo_write=True,
        )


def test_emergency_stop_blocks_send_and_active_operations_can_end():
    session = ProtocolSession(
        SafetyPolicy(
            mode=ExecutionMode.WRITE,
            authorized_nodes=frozenset({10}),
        ),
        bus=RecordingBus(),
    )
    session.begin_operation("test", node_id=10)
    session.emergency_stop()

    frame = can.Message(arbitration_id=0x60A, data=b"\x00" * 8, is_extended_id=False)
    with pytest.raises(RuntimeError):
        session.send(frame, operation="test", node_id=10)

    session.reset_stop()
    session.end_operation("test")
    assert session.active_operations == frozenset()


def test_safety_bus_adapter_passive_dry_run():
    bus = RecordingBus()
    session = ProtocolSession(
        SafetyPolicy(mode=ExecutionMode.PASSIVE),
        bus=bus,
    )
    adapter = SafetyBusAdapter(bus, session)
    frame = can.Message(
        arbitration_id=0x60A,
        data=b"\x23\x00\x20\x00\x01\x00\x00\x00",
        is_extended_id=False,
    )

    record = adapter.send(frame)

    assert record.sent is False
    assert bus.sent == []
    assert len(session.export_records()) == 1


def test_safety_bus_adapter_allows_write_when_authorized():
    bus = RecordingBus()
    session = ProtocolSession(
        SafetyPolicy(
            mode=ExecutionMode.WRITE,
            authorized_nodes=frozenset({10}),
            allow_pdo_write=True,
        ),
        bus=bus,
    )
    adapter = SafetyBusAdapter(bus, session)
    frame = can.Message(
        arbitration_id=0x20A,
        data=b"\x01\x02",
        is_extended_id=False,
    )

    record = adapter.send(frame)

    assert record.sent is True
    assert len(bus.sent) == 1
