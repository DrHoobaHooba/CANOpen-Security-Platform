"""Evidence export helpers for CANopen test findings."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Mapping
from xml.etree.ElementTree import Element, SubElement, tostring


def _findings(payload: Mapping) -> list[Mapping]:
    for key in ("findings", "anomalies", "device_anomalies"):
        value = payload.get(key)
        if isinstance(value, list):
            return [item for item in value if isinstance(item, Mapping)]
    return []


class EvidenceExporter:
    """Write test evidence in common automation and reporting formats."""

    def __init__(self, output_dir: Path) -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def export_json(self, payload: Mapping, name: str = "results.json") -> Path:
        path = self.output_dir / name
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return path

    def export_capture(
        self,
        capture: Any,
        name: str = "can_capture.json",
    ) -> Path:
        payload = {
            "summary": capture.summary(),
            "frames": capture.frames(),
        }
        return self.export_json(payload, name=name)

    def export_soak_report(
        self,
        report: Mapping,
        name: str = "soak_report.json",
    ) -> Path:
        return self.export_json(report, name=name)

    def export_csv(self, payload: Mapping, name: str = "findings.csv") -> Path:
        path = self.output_dir / name
        findings = _findings(payload)
        columns = (
            "requirement_id",
            "title",
            "node_id",
            "severity",
            "status",
            "timestamp",
            "details",
        )
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
            writer.writeheader()
            for finding in findings:
                row = dict(finding)
                row.setdefault("details", finding.get("message", ""))
                writer.writerow({column: row.get(column, "") for column in columns})
        return path

    def export_sarif(self, payload: Mapping, name: str = "findings.sarif") -> Path:
        findings = _findings(payload)
        rules = {}
        results = []
        for finding in findings:
            rule_id = str(finding.get("requirement_id") or finding.get("type") or "CANopenFinding")
            rules.setdefault(
                rule_id,
                {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": str(finding.get("title") or rule_id)},
                },
            )
            severity = str(finding.get("severity", "warning")).lower()
            level = "error" if severity in ("critical", "high", "error") else "warning"
            results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": str(finding.get("details") or finding.get("message") or rule_id)},
            })

        sarif = {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "CANopen Security Platform",
                        "informationUri": "https://canopen.org",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }],
        }
        path = self.output_dir / name
        path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
        return path

    def export_junit(self, payload: Mapping, name: str = "results.xml") -> Path:
        findings = _findings(payload)
        suite = Element("testsuite")
        suite.set("name", "CANopen Security Platform")
        suite.set("tests", str(len(findings)))
        failures = sum(
            1 for finding in findings
            if str(finding.get("status", "fail")).lower() in ("fail", "failed", "error")
        )
        suite.set("failures", str(failures))

        for finding in findings:
            case = SubElement(
                suite,
                "testcase",
                {
                    "name": str(finding.get("title") or finding.get("type") or "CANopen test"),
                    "classname": str(finding.get("requirement_id") or "CANopen"),
                },
            )
            status = str(finding.get("status", "fail")).lower()
            if status in ("fail", "failed", "error"):
                failure = SubElement(case, "failure")
                failure.set("message", str(finding.get("details") or finding.get("message") or "Failure"))

        path = self.output_dir / name
        path.write_bytes(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" + tostring(suite, encoding="utf-8"))
        return path

    def export_pdf(self, payload: Mapping, name: str = "results.pdf") -> Path:
        """Export a dependency-free, one-page PDF summary."""
        findings = _findings(payload)
        lines = [
            "CANopen Security Platform Report",
            f"Findings: {len(findings)}",
        ]
        for finding in findings[:40]:
            title = str(finding.get("title") or finding.get("type") or "Finding")
            status = str(finding.get("status") or "unknown")
            lines.append(f"- [{status}] {title}")

        escaped = []
        for line in lines:
            safe = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            escaped.append(f"BT /F1 11 Tf 50 {740 - 16 * len(escaped)} Td ({safe[:100]}) Tj ET")
        stream = ("\n".join(escaped)).encode("latin-1", "replace")

        objects = [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n"
            + stream + b"\nendstream",
        ]

        pdf = bytearray(b"%PDF-1.4\n")
        offsets = [0]
        for index, obj in enumerate(objects, start=1):
            offsets.append(len(pdf))
            pdf.extend(f"{index} 0 obj\n".encode("ascii"))
            pdf.extend(obj)
            pdf.extend(b"\nendobj\n")

        xref = len(pdf)
        pdf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        pdf.extend(b"0000000000 65535 f \n")
        for offset in offsets[1:]:
            pdf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
        pdf.extend(
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref}\n%%EOF\n".encode("ascii")
        )

        path = self.output_dir / name
        path.write_bytes(pdf)
        return path
