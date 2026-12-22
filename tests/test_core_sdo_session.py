import can
import pytest

from canopen_security_platform.core.sdo_session import (
    SDOAbortCode,
    SDOStateError,
    SDOTransfer,
)


def test_expedited_download_frame():
    transfer = SDOTransfer(10, 0x2000, 1)
    frame = transfer.expedited_download(b"\x01\x02")

    assert frame.arbitration_id == 0x60A
    assert frame.data[0] == 0x2B
    assert frame.data[1:4] == b"\x00\x20\x01"
    assert frame.data[4:6] == b"\x01\x02"


def test_expedited_upload_frame():
    transfer = SDOTransfer(10, 0x1018, 4)
    frame = transfer.expedited_upload()

    assert frame.arbitration_id == 0x60A
    assert frame.data == b"\x40\x18\x10\x04\x00\x00\x00\x00"


def test_segmented_download_toggle_and_last_segment():
    transfer = SDOTransfer(10, 0x2001)
    transfer.initiate_segmented_download(10)

    first = transfer.download_segment(b"1234567")
    assert first.data[0] == 0x00

    last = transfer.download_segment(b"89", last=True)
    assert last.data[0] == 0x1B
    assert transfer.complete is True


def test_segmented_download_rejects_wrong_length():
    transfer = SDOTransfer(10, 0x2001)
    transfer.initiate_segmented_download(10)
    with pytest.raises(ValueError):
        transfer.download_segment(b"")
    with pytest.raises(ValueError):
        transfer.download_segment(b"x" * 8)


def test_toggle_cannot_be_restarted():
    transfer = SDOTransfer(10, 0x2001)
    transfer.expedited_upload()
    with pytest.raises(SDOStateError):
        transfer.expedited_upload()


def test_abort_frame():
    transfer = SDOTransfer(10, 0x2001, 2)
    frame = transfer.abort(SDOAbortCode.OBJECT_NOT_IN_DICTIONARY)

    assert frame.arbitration_id == 0x60A
    assert frame.data == b"\x80\x01\x20\x02\x00\x00\x02\x06"


def test_parse_expedited_response_and_abort():
    upload_response = can.Message(
        arbitration_id=0x58A,
        data=b"\x43\x18\x10\x04\x78\x56\x34\x12",
        is_extended_id=False,
    )
    response = SDOTransfer.parse_response(upload_response)
    assert response.index == 0x1018
    assert response.subindex == 4
    assert response.data == b"\x78\x56\x34\x12"
    assert response.aborted is False

    abort_response = can.Message(
        arbitration_id=0x58A,
        data=b"\x80\x01\x20\x00\x00\x00\x02\x06",
        is_extended_id=False,
    )
    response = SDOTransfer.parse_response(abort_response)
    assert response.aborted is True
    assert response.abort_code == SDOAbortCode.OBJECT_NOT_IN_DICTIONARY
