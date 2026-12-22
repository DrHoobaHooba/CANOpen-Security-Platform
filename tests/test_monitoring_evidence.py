import can
import pytest

from canopen_security_platform.monitoring.evidence import EvidenceCapture


def test_evidence_capture_rx_tx_and_timing():
    capture = EvidenceCapture(max_frames=10)
    heartbeat = can.Message(arbitration_id=0x70A, data=b"\x05", is_extended_id=False)

    capture.record_rx(heartbeat, timestamp=100.0)
    capture.record_rx(heartbeat, timestamp=100.2)
    capture.record_tx(
        can.Message(arbitration_id=0x60A, data=b"\x40\x00\x10\x00", is_extended_id=False),
        timestamp=100.1,
    )
    capture.record_bus_state("ACTIVE", timestamp=100.0)
    capture.stop()

    frames = capture.frames()
    assert len(frames) == 3
    assert frames[0]["direction"] == "rx"
    assert frames[2]["direction"] == "tx"

    timing = capture.timing()
    assert timing["0x70A"]["count"] == 2
    assert timing["0x70A"]["minimum_ms"] == pytest.approx(200.0)
    assert timing["0x70A"]["maximum_ms"] == pytest.approx(200.0)

    summary = capture.summary()
    assert summary["frame_count"] == 3
    assert summary["bus_state_changes"][0]["state"] == "ACTIVE"


def test_evidence_capture_limits_and_invalid_direction():
    with pytest.raises(ValueError):
        EvidenceCapture(max_frames=0)

    capture = EvidenceCapture(max_frames=2)
    frame = can.Message(arbitration_id=0x80, data=b"", is_extended_id=False)

    with pytest.raises(ValueError):
        capture.record_message(frame, direction="broadcast")

    capture.record_rx(frame)
    capture.record_tx(frame)
    capture.record_rx(frame)
    assert len(capture.frames()) == 2
