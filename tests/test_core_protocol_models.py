import can
import pytest

from canopen_security_platform.core.protocol_models import (
    EMCYModel,
    LSSCommand,
    LSSModel,
    MappingEntry,
    NMTCommand,
    NMTModel,
    NMTState,
    PDOModel,
    SYNCModel,
)


def test_pdo_mapping_round_trip():
    entry = MappingEntry(index=0x607A, subindex=0, data_length=32)
    encoded = entry.encode()

    assert encoded == 0x607A0020
    assert MappingEntry.decode(encoded) == entry


def test_pdo_mapping_rejects_empty_and_oversized():
    assert PDOModel.validate_mapping([MappingEntry(0x2000, 0, 16)]) == 16
    with pytest.raises(ValueError):
        PDOModel.validate_mapping([])
    with pytest.raises(ValueError):
        PDOModel.validate_mapping([MappingEntry(0x2000, 0, 64)] * 2)


def test_pdo_classic_frame_limits():
    frame = PDOModel.build_message(0x20A, b"\x01\x02\x03", fd=False)
    assert frame.arbitration_id == 0x20A
    assert frame.data == b"\x01\x02\x03"
    with pytest.raises(ValueError):
        PDOModel.build_message(0x20A, b"\x00" * 9)


def test_nmt_command_and_state_transition():
    frame = NMTModel.build_command(NMTCommand.START, 10)
    assert frame.arbitration_id == 0
    assert frame.data == b"\x01\x0A"

    assert NMTModel.validate_transition(
        NMTState.PRE_OPERATIONAL,
        NMTState.OPERATIONAL,
    )
    assert not NMTModel.validate_transition(
        NMTState.INITIALISING,
        NMTState.OPERATIONAL,
    )


def test_heartbeat_and_sync_frames():
    heartbeat = NMTModel.build_heartbeat(10, NMTState.OPERATIONAL)
    assert heartbeat.arbitration_id == 0x70A
    assert heartbeat.data == b"\x05"

    sync = SYNCModel.build(240)
    assert sync.arbitration_id == 0x080
    assert sync.data == b"\xF0"


def test_emcy_and_lss_frames():
    emcy = EMCYModel.build(10, 0x1234, 0x08)
    assert emcy.arbitration_id == 0x08A
    assert emcy.data[0:3] == b"\x34\x12\x08"

    lss = LSSModel.build(
        LSSCommand.SWITCH_SELECTIVE_VENDOR_ID,
        b"\x78\x56\x34\x12",
    )
    assert lss.arbitration_id == 0x7E4
    assert lss.data[0] == LSSCommand.SWITCH_SELECTIVE_VENDOR_ID
