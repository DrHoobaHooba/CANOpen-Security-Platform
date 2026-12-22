import can
import pytest

from canopen_security_platform.core.lss_session import (
    LSSIdentity,
    LSSSession,
    LSSState,
    LSSStateError,
)


def test_lss_configuration_and_exit():
    session = LSSSession()
    enter = session.enter_configuration()

    assert enter.arbitration_id == 0x7E4
    assert enter.data[:2] == b"\x04\x01"
    assert session.state == LSSState.CONFIGURATION

    exit_frame = session.exit_configuration()
    assert exit_frame.data[:2] == b"\x04\x00"
    assert session.state == LSSState.WAITING


def test_lss_requires_configuration_mode():
    session = LSSSession()
    with pytest.raises(LSSStateError):
        session.configure_node_id(10)


def test_lss_select_and_configure_identity():
    session = LSSSession()
    session.enter_configuration()
    identity = LSSIdentity(
        vendor_id=0x12345678,
        product_code=0x01020304,
        revision_number=7,
        serial_number=0xDEADBEEF,
    )

    frames = session.select_identity(identity)
    assert [frame.data[0] for frame in frames] == [0x40, 0x41, 0x42, 0x43]

    frame = session.configure_node_id(10)
    assert frame.data[:2] == b"\x11\x0A"
    assert session.node_id == 10

    bitrate = session.configure_bitrate(0)
    assert bitrate.data[:2] == b"\x13\x00"

    activation = session.activate_bitrate(100)
    assert activation.data[:5] == b"\x15\x64\x00\x64\x00"

    store = session.store_configuration()
    assert store.data[0] == 0x17


def test_lss_fastscan_frame_sequence():
    session = LSSSession()
    session.enter_configuration()
    identity = LSSIdentity(1, 2, 3, 4)
    frames = session.fastscan_frames(identity, mask=0x00000003)

    # Four identity fields, two selected bits each.
    assert len(frames) == 8
    assert frames[0].data[0] == 0x4C
    assert frames[0].data[1] == 0
    assert frames[-1].data[0] == 0x4F


def test_lss_response_parsing():
    session = LSSSession()
    vendor_response = can.Message(
        arbitration_id=0x7E4,
        data=b"\x5A\x78\x56\x34\x12\x00\x00\x00",
        is_extended_id=False,
    )
    parsed = session.parse_response(vendor_response)
    assert parsed["identity_value"] == 0x12345678

