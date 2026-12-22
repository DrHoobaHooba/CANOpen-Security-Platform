import can
import pytest

from canopen_security_platform.core.sdo_session import (
    SDOBlockTransfer,
    SDOStateError,
    crc16_ccitt,
)


def test_block_download_initiation_with_crc():
    transfer = SDOBlockTransfer(
        node_id=10,
        index=0x2000,
        subindex=0,
        size=100,
        crc=True,
    )
    frame = transfer.initiate_download()

    assert frame.arbitration_id == 0x60A
    assert frame.data[0] == 0xC1
    assert frame.data[1:3] == b"\x00\x20"
    assert frame.data[3] == 0
    assert int.from_bytes(frame.data[4:8], "little") == 100


def test_block_download_sequence_ack_and_crc_end():
    transfer = SDOBlockTransfer(10, 0x2000, 0, size=16)
    frames = transfer.download_block(
        [b"1234567", b"ABCDEFG", b"last"],
        last=True,
    )

    assert len(frames) == 3
    assert frames[0].data[0] == 1
    assert frames[1].data[0] == 2
    assert frames[2].data[0] == 0x83
    assert transfer.complete is True
    assert transfer.received == b"1234567ABCDEFGlast"

    ack = transfer.acknowledge_download(2)
    assert ack.arbitration_id == 0x58A
    assert ack.data[:3] == b"\xA2\x02\x00"

    end = transfer.end_download()
    assert end.data[0] == 0xC3
    assert int.from_bytes(end.data[1:3], "little") == crc16_ccitt(
        bytes(transfer.received)
    )


def test_block_sequence_overflow_and_invalid_ack():
    transfer = SDOBlockTransfer(10, 0x2000, 0)
    frames = transfer.download_block([b"a"] * 127)
    assert len(frames) == 127
    assert frames[-1].data[0] == 127

    with pytest.raises(SDOStateError):
        transfer.download_block([b"a"], last=True)

    with pytest.raises(ValueError):
        transfer.acknowledge_download(128)


def test_block_upload_initiation_and_request():
    transfer = SDOBlockTransfer(10, 0x1018, 4, crc=True)
    initiation = transfer.initiate_upload()

    assert initiation.arbitration_id == 0x60A
    assert initiation.data[:4] == b"\xA1\x18\x10\x04"

    request = transfer.upload_block_request(32)
    assert request.arbitration_id == 0x60A
    assert request.data[:2] == b"\xA3\x20"


def test_parse_block_segment_and_abort():
    transfer = SDOBlockTransfer(10, 0x2000, 0)
    segment = can.Message(
        arbitration_id=0x58A,
        data=b"\x81ABCDEF0",
        is_extended_id=False,
    )
    parsed = transfer.parse_block_response(segment)
    assert parsed["sequence"] == 1
    assert parsed["last"] is True

    abort = can.Message(
        arbitration_id=0x58A,
        data=b"\x80\x00\x20\x00\x00\x00\x03\x05",
        is_extended_id=False,
    )
    parsed = transfer.parse_block_response(abort)
    assert parsed["aborted"] is True
