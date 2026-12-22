import pytest
import can
import uuid

from canopen_security_platform.core.hil import (
    HardwareLabProfile,
    HILGate,
    VirtualCANHarness,
)


def test_hil_gate_requires_isolated_verified_lab():
    profile = HardwareLabProfile(
        name="CANopen bench",
        isolated_network=False,
        authorized_hardware=("bench-node-10",),
        operator_present=True,
        emergency_stop_verified=True,
        recovery_procedure_verified=False,
    )
    gate = HILGate(profile)

    with pytest.raises(PermissionError):
        gate.authorize()

    assert "isolated" in " ".join(profile.validate()).lower()


def test_hil_gate_authorizes_allowlisted_target():
    profile = HardwareLabProfile(
        name="CANopen bench",
        isolated_network=True,
        authorized_hardware=("bench-node-10",),
        operator_present=True,
        emergency_stop_verified=True,
        recovery_procedure_verified=True,
    )
    gate = HILGate(profile)
    gate.authorize()

    gate.require_authorized_target("bench-node-10")
    with pytest.raises(PermissionError):
        gate.require_authorized_target("production-node")


def test_virtual_can_harness_exchange():
    channel = f"canopen-hil-{uuid.uuid4()}"
    responder = can.Bus(
        interface="virtual",
        channel=channel,
        bitrate=250000,
        receive_own_messages=False,
    )

    try:
        with VirtualCANHarness(channel=channel) as harness:
            request = can.Message(
                arbitration_id=0x60A,
                data=b"\x40\x00\x10\x00\x00\x00\x00\x00",
                is_extended_id=False,
            )
            harness.send(request)
            received = responder.recv(timeout=0.2)
            assert received is not None
            responder.send(can.Message(
                arbitration_id=0x58A,
                data=b"\x43\x00\x10\x00\x78\x56\x34\x12",
                is_extended_id=False,
            ))
            response = harness.receive(timeout=0.2)
            assert response is not None
            assert response.arbitration_id == 0x58A
            assert harness.capture.summary()["frame_count"] == 2
    finally:
        responder.shutdown()
