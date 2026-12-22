import time

import pytest

from canopen_security_platform.core.soak import (
    RecoverySnapshot,
    RegressionBaseline,
    SoakRunner,
)


def test_soak_runner_recovers_and_limits_iterations():
    runner = SoakRunner(
        duration_seconds=1.0,
        max_iterations=5,
        recovery_interval_seconds=0.01,
    )

    def stress(index):
        return 1

    def recovery():
        return RecoverySnapshot(
            timestamp=time.time(),
            heartbeat_received=True,
            sdo_responsive=True,
            pdo_responsive=True,
            bus_active=True,
        )

    result = runner.run(stress, recovery)
    summary = result.summary()

    assert result.iterations == 5
    assert result.frames_sent == 5
    assert result.exceptions == 0
    assert summary["recovered"] is True


def test_soak_runner_counts_exceptions():
    runner = SoakRunner(
        duration_seconds=0.2,
        max_iterations=3,
        recovery_interval_seconds=1.0,
    )

    def stress(index):
        raise RuntimeError("stress failure")

    def recovery():
        return RecoverySnapshot(
            timestamp=time.time(),
            heartbeat_received=True,
            sdo_responsive=True,
            pdo_responsive=True,
            bus_active=True,
        )

    result = runner.run(stress, recovery)
    assert result.exceptions == 3
    assert result.frames_sent == 0


def test_regression_baseline_validation():
    runner = SoakRunner(
        duration_seconds=1.0,
        max_iterations=3,
        recovery_interval_seconds=0.01,
    )
    result = runner.run(
        lambda index: 1,
        lambda: RecoverySnapshot(
            timestamp=time.time(),
            heartbeat_received=True,
            sdo_responsive=True,
            pdo_responsive=True,
            bus_active=True,
        ),
    )
    baseline = RegressionBaseline(
        name="resource-stress-v1",
        expected_frames=3,
        maximum_exceptions=0,
        require_recovery=True,
    )

    report = baseline.validate(result)
    assert report["status"] == "pass"
    assert report["issues"] == []


def test_soak_runner_stop():
    runner = SoakRunner(duration_seconds=10.0, max_iterations=100)
    runner.stop()
    result = runner.run(lambda index: 1, lambda: RecoverySnapshot(
        timestamp=time.time(),
        heartbeat_received=True,
        sdo_responsive=True,
        pdo_responsive=True,
        bus_active=True,
    ))

    assert result.iterations == 0
    assert result.stopped is True
