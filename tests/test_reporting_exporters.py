import json
from pathlib import Path

import can
from canopen_security_platform.monitoring.evidence import EvidenceCapture
from canopen_security_platform.reporting.exporters import EvidenceExporter


def test_evidence_exporters(tmp_path):
    payload = {
        "findings": [
            {
                "requirement_id": "DS301-SDO",
                "title": "SDO toggle violation",
                "node_id": 10,
                "severity": "high",
                "status": "fail",
                "timestamp": 1234,
                "details": "Device repeated toggle 0.",
            }
        ]
    }
    exporter = EvidenceExporter(tmp_path)

    json_path = exporter.export_json(payload)
    csv_path = exporter.export_csv(payload)
    sarif_path = exporter.export_sarif(payload)
    junit_path = exporter.export_junit(payload)

    assert json.loads(json_path.read_text())["findings"][0]["node_id"] == 10
    assert "DS301-SDO" in csv_path.read_text()
    assert '"ruleId": "DS301-SDO"' in sarif_path.read_text()
    assert b"<failure" in junit_path.read_bytes()


def test_capture_export(tmp_path):
    capture = EvidenceCapture()
    capture.record_rx(
        can.Message(arbitration_id=0x70A, data=b"\x05", is_extended_id=False),
        timestamp=100.0,
    )
    capture.stop()

    path = EvidenceExporter(tmp_path).export_capture(capture)
    exported = json.loads(path.read_text())

    assert exported["summary"]["frame_count"] == 1
    assert exported["frames"][0]["arbitration_id"] == "0x70A"


def test_pdf_export(tmp_path):
    payload = {
        "findings": [
            {
                "title": "SDO timeout",
                "status": "fail",
            }
        ]
    }
    path = EvidenceExporter(tmp_path).export_pdf(payload)
    data = path.read_bytes()

    assert data.startswith(b"%PDF-1.4")
    assert b"%%EOF" in data
