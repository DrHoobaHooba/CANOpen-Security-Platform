import pytest

from canopen_security_platform.core.conformance import DS301_REQUIREMENTS
from canopen_security_platform.core.reproducibility import (
    ConformanceTestRunner,
    create_reproduction_metadata,
)


def test_reproduction_metadata_digest_and_nodes():
    metadata = create_reproduction_metadata(
        run_id="run-123",
        seed=42,
        software_version="0.5.0",
        interface="pcan",
        channel="PCAN_USBBUS1",
        bitrate=250000,
        execution_mode="read_only",
        authorized_nodes=[10, 3, 10],
        config={"bus": {"bitrate": 250000}},
    )
    payload = metadata.to_dict()

    assert payload["run_id"] == "run-123"
    assert payload["seed"] == 42
    assert payload["authorized_nodes"] == (3, 10)
    assert len(payload["config_digest"]) == 64


def test_profile_runner_registered_and_unsupported():
    runner = ConformanceTestRunner()
    runner.register(
        "DS301-SDO",
        lambda requirement: ("pass", "SDO protocol response verified"),
    )
    requirements = (
        DS301_REQUIREMENTS[3],
        DS301_REQUIREMENTS[4],
    )

    results = runner.execute(requirements)

    assert results[0].status == "pass"
    assert results[0].details == "SDO protocol response verified"
    assert results[1].status == "unsupported"


def test_profile_runner_exception_status():
    runner = ConformanceTestRunner()
    runner.register(
        "DS301-SDO",
        lambda requirement: (_ for _ in ()).throw(RuntimeError("timeout")),
    )
    result = runner.execute((DS301_REQUIREMENTS[3],))[0]

    assert result.status == "error"
    assert "RuntimeError: timeout" in result.details
