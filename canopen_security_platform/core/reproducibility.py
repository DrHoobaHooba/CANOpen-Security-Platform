"""Reproducible-run metadata and profile execution helpers."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import platform
import socket
import sys
from typing import Iterable, Mapping, Optional

from .conformance import ConformanceRequirement


@dataclass(frozen=True)
class ReproductionMetadata:
    run_id: str
    started_at: str
    seed: Optional[int]
    software_version: str
    python_version: str
    platform: str
    hostname: str
    interface: str
    channel: str
    bitrate: int
    execution_mode: str
    authorized_nodes: tuple[int, ...]
    config_digest: str
    od_digests: tuple[dict, ...] = ()

    def to_dict(self) -> dict:
        return asdict(self)


def digest_data(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_mapping(payload: Mapping) -> str:
    import json

    serialized = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return digest_data(serialized)


def create_reproduction_metadata(
    *,
    run_id: str,
    seed: Optional[int],
    software_version: str,
    interface: str,
    channel: str,
    bitrate: int,
    execution_mode: str,
    authorized_nodes: Iterable[int],
    config: Mapping,
    od_digests: Iterable[Mapping] = (),
) -> ReproductionMetadata:
    return ReproductionMetadata(
        run_id=run_id,
        started_at=datetime.now(timezone.utc).isoformat(),
        seed=seed,
        software_version=software_version,
        python_version=sys.version,
        platform=platform.platform(),
        hostname=socket.gethostname(),
        interface=interface,
        channel=channel,
        bitrate=bitrate,
        execution_mode=execution_mode,
        authorized_nodes=tuple(sorted(set(int(node_id) for node_id in authorized_nodes))),
        config_digest=digest_mapping(config),
        od_digests=tuple(dict(item) for item in od_digests),
    )


@dataclass(frozen=True)
class ProfileTestResult:
    requirement_id: str
    title: str
    specification: str
    section: str
    status: str
    details: str

    def to_dict(self) -> dict:
        return asdict(self)


class ConformanceTestRunner:
    """Execute declarative profile requirements through registered strategy callbacks."""

    def __init__(self) -> None:
        self._strategies = {}

    def register(self, requirement_id: str, strategy) -> None:
        if not callable(strategy):
            raise TypeError("strategy must be callable")
        self._strategies[requirement_id] = strategy

    def execute(
        self,
        requirements: Iterable[ConformanceRequirement],
    ) -> list[ProfileTestResult]:
        results: list[ProfileTestResult] = []
        for requirement in requirements:
            strategy = self._strategies.get(requirement.requirement_id)
            if strategy is None:
                results.append(
                    ProfileTestResult(
                        requirement_id=requirement.requirement_id,
                        title=requirement.title,
                        specification=requirement.specification,
                        section=requirement.section,
                        status="unsupported",
                        details="No implementation or device-profile strategy is registered.",
                    )
                )
                continue

            try:
                outcome = strategy(requirement)
                if isinstance(outcome, tuple) and len(outcome) == 2:
                    status, details = outcome
                elif isinstance(outcome, str):
                    status, details = outcome, ""
                else:
                    status, details = "pass", str(outcome)
            except Exception as exc:
                status, details = "error", f"{type(exc).__name__}: {exc}"

            normalized = str(status).lower()
            if normalized not in ("pass", "fail", "warning", "skip", "unsupported", "error"):
                normalized = "error"
            results.append(
                ProfileTestResult(
                    requirement_id=requirement.requirement_id,
                    title=requirement.title,
                    specification=requirement.specification,
                    section=requirement.section,
                    status=normalized,
                    details=details,
                )
            )
        return results
