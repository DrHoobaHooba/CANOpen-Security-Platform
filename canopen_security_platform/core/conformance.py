"""Declarative CANopen conformance profiles and requirement registry."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Optional


@dataclass(frozen=True)
class ConformanceRequirement:
    requirement_id: str
    title: str
    specification: str
    section: str
    category: str
    test_strategy: str


@dataclass(frozen=True)
class ConformanceProfile:
    profile_id: str
    title: str
    version: str
    requirements: tuple[ConformanceRequirement, ...] = ()
    allowed_vendor_extensions: tuple[str, ...] = ()


DS301_REQUIREMENTS = (
    ConformanceRequirement(
        "DS301-DEVICE-TYPE",
        "Device type object",
        "CANopen DS301",
        "0x1000",
        "object_dictionary",
        "Read 0x1000 and validate the 32-bit device type layout.",
    ),
    ConformanceRequirement(
        "DS301-ERROR-REGISTER",
        "Error register behavior",
        "CANopen DS301",
        "0x1001",
        "emergency",
        "Verify 0x1001 consistency with active and cleared EMCY conditions.",
    ),
    ConformanceRequirement(
        "DS301-IDENTITY",
        "Identity object structure",
        "CANopen DS301",
        "0x1018",
        "object_dictionary",
        "Read 0x1018 subobjects and validate vendor, product, revision, and serial values.",
    ),
    ConformanceRequirement(
        "DS301-SDO",
        "SDO transfer protocol",
        "CANopen DS301",
        "SDO",
        "transport",
        "Test expedited, segmented, block, abort, toggle, timeout, and access cases.",
    ),
    ConformanceRequirement(
        "DS301-PDO",
        "PDO communication and mapping",
        "CANopen DS301",
        "0x1400-0x1BFF",
        "process_data",
        "Validate COB-ID, transmission type, inhibit/event timing, mappings, and synchronization.",
    ),
    ConformanceRequirement(
        "DS301-NMT",
        "NMT state machine",
        "CANopen DS301",
        "NMT",
        "network_management",
        "Validate boot-up, pre-operational, operational, stopped, reset, and forbidden transitions.",
    ),
    ConformanceRequirement(
        "DS301-GUARD",
        "Node guarding and heartbeat",
        "CANopen DS301",
        "0x100C/0x100D/0x1017",
        "error_control",
        "Verify guard-time, lifetime-factor, heartbeat period, timeout, and recovery behavior.",
    ),
    ConformanceRequirement(
        "DS301-SYNC",
        "SYNC producer and consumer",
        "CANopen DS301",
        "0x1005/0x1006/0x1007/0x1019",
        "synchronization",
        "Validate period, counter, precedence, and synchronous PDO behavior.",
    ),
)

DS402_REQUIREMENTS = (
    ConformanceRequirement(
        "DS402-CONTROL-6040",
        "Drive control word",
        "CANopen DS402",
        "0x6040",
        "motion",
        "Validate control-word command sequences and impossible bit combinations.",
    ),
    ConformanceRequirement(
        "DS402-STATUS-6041",
        "Drive status word",
        "CANopen DS402",
        "0x6041",
        "motion",
        "Validate status bits against actual device state and control-word transitions.",
    ),
    ConformanceRequirement(
        "DS402-MODES-6060",
        "Modes of operation",
        "CANopen DS402",
        "0x6060/0x6061",
        "motion",
        "Test supported, unsupported, and mode-switch boundaries.",
    ),
    ConformanceRequirement(
        "DS402-FAULT-605A",
        "Fault reaction",
        "CANopen DS402",
        "0x605A",
        "motion",
        "Validate fault-reaction option behavior and recovery after reset.",
    ),
    ConformanceRequirement(
        "DS402-POSITION",
        "Position control boundaries",
        "CANopen DS402",
        "0x607A/0x6081/0x6083/0x6084",
        "motion",
        "Test target, velocity, acceleration, and deceleration limits and scaling.",
    ),
    ConformanceRequirement(
        "DS402-HOMING-6098",
        "Homing method and behavior",
        "CANopen DS402",
        "0x6098/0x6099/0x609A",
        "motion",
        "Validate supported homing methods, offsets, speeds, and state-word completion.",
    ),
    ConformanceRequirement(
        "DS402-TORQUE-6071",
        "Torque control",
        "CANopen DS402",
        "0x6071/0x6072/0x6073",
        "motion",
        "Validate torque target, limit, ramp, scaling, and prohibited mode combinations.",
    ),
    ConformanceRequirement(
        "DS402-PROFILE-6080",
        "Profile velocity and acceleration",
        "CANopen DS402",
        "0x6080-0x6085",
        "motion",
        "Validate max profile velocity, acceleration/deceleration, and quick-stop behavior.",
    ),
)

DS305_REQUIREMENTS = (
    ConformanceRequirement(
        "DS305-LSS-IDENTITY",
        "LSS identity fastscan",
        "CANopen DS305",
        "LSS",
        "configuration",
        "Test global, selective, identity-inquiry, and fastscan workflows.",
    ),
    ConformanceRequirement(
        "DS305-LSS-CONFIG",
        "LSS node and baud configuration",
        "CANopen DS305",
        "LSS",
        "configuration",
        "Test node-ID assignment, bitrate selection, activation, and store/restore.",
    ),
)

PROFILE_REGISTRY = {
    "DS301": ConformanceProfile(
        profile_id="DS301",
        title="CANopen Application and Communication Profile",
        version="v4",
        requirements=DS301_REQUIREMENTS,
    ),
    "DS305": ConformanceProfile(
        profile_id="DS305",
        title="CANopen LSS",
        version="v1",
        requirements=DS305_REQUIREMENTS,
    ),
    "DS402": ConformanceProfile(
        profile_id="DS402",
        title="CANopen Drives and Motion Control",
        version="v3",
        requirements=DS402_REQUIREMENTS,
    ),
}


def get_profile(profile_id: str) -> ConformanceProfile:
    try:
        return PROFILE_REGISTRY[profile_id.upper()]
    except KeyError as exc:
        raise KeyError(f"unknown conformance profile: {profile_id}") from exc


def requirements_for(profile_ids: Iterable[str]) -> tuple[ConformanceRequirement, ...]:
    requirements: list[ConformanceRequirement] = []
    for profile_id in profile_ids:
        requirements.extend(get_profile(profile_id).requirements)
    return tuple(requirements)


@dataclass(frozen=True)
class DeviceProfile:
    profile_id: str
    title: str
    vendor_id: Optional[int] = None
    product_code: Optional[int] = None
    required_objects: tuple[int, ...] = ()
    prohibited_write_objects: tuple[int, ...] = ()
    safety_critical: bool = False

    def validate_object_dictionary(self, object_dictionary: object) -> list[str]:
        indices = getattr(object_dictionary, "indices", None)
        if callable(indices):
            indices = indices()
        if indices is None:
            indices = object_dictionary.keys() if hasattr(object_dictionary, "keys") else ()

        available = set()
        for raw_index in indices:
            try:
                available.add(int(raw_index))
            except (TypeError, ValueError):
                continue

        issues: list[str] = []
        for required in self.required_objects:
            if required not in available:
                issues.append(
                    f"{self.profile_id}: required object 0x{required:04X} is missing"
                )

        for prohibited in self.prohibited_write_objects:
            if prohibited not in available:
                continue
            try:
                entry = object_dictionary[prohibited]
            except (KeyError, TypeError):
                continue
            access_type = getattr(entry, "access_type", None)
            if access_type is not None and str(access_type).lower() not in ("ro", "const"):
                issues.append(
                    f"{self.profile_id}: object 0x{prohibited:04X} must not be writeable"
                )

        if self.safety_critical:
            if 0x1001 not in available:
                issues.append(
                    f"{self.profile_id}: safety-critical profile requires error register 0x1001"
                )
            if 0x1018 not in available:
                issues.append(
                    f"{self.profile_id}: safety-critical profile requires identity 0x1018"
                )

        return issues


DEVICE_PROFILE_REGISTRY = {
    "CANOPEN-IO": DeviceProfile(
        profile_id="CANOPEN-IO",
        title="Generic CANopen I/O device",
        required_objects=(0x1000, 0x1001, 0x1018),
    ),
    "DS402": DeviceProfile(
        profile_id="DS402",
        title="CANopen drive and motion control",
        required_objects=(0x6040, 0x6041, 0x6060, 0x6061),
        prohibited_write_objects=(0x1018,),
        safety_critical=True,
    ),
    "BATTERY": DeviceProfile(
        profile_id="BATTERY",
        title="Battery management and traction support",
        required_objects=(0x1000, 0x1001, 0x1018),
        safety_critical=True,
    ),
    "TRACTION": DeviceProfile(
        profile_id="TRACTION",
        title="Traction and motion system",
        required_objects=(0x6040, 0x6041, 0x605A),
        prohibited_write_objects=(0x1018,),
        safety_critical=True,
    ),
    "CANOPEN-LIFT": DeviceProfile(
        profile_id="CANOPEN-LIFT",
        title="CANopen lift and hoisting system",
        required_objects=(0x6040, 0x6041, 0x605A, 0x607A, 0x6083, 0x6084),
        prohibited_write_objects=(0x1018,),
        safety_critical=True,
    ),
    "CANOPEN-IOT": DeviceProfile(
        profile_id="CANOPEN-IOT",
        title="CANopen sensor and I/O gateway",
        required_objects=(0x1000, 0x1001, 0x1018),
        prohibited_write_objects=(0x1000, 0x1001, 0x1018),
        safety_critical=False,
    ),
    "CANOPEN-MOTOR": DeviceProfile(
        profile_id="CANOPEN-MOTOR",
        title="CANopen motor controller",
        required_objects=(0x6040, 0x6041, 0x6060, 0x6061, 0x6071, 0x607A),
        prohibited_write_objects=(0x1018,),
        safety_critical=True,
    ),
    "CANOPEN-BMS": DeviceProfile(
        profile_id="CANOPEN-BMS",
        title="CANopen battery management system",
        required_objects=(0x1000, 0x1001, 0x1018, 0x2000),
        prohibited_write_objects=(0x1000, 0x1018),
        safety_critical=True,
    ),
    "CANOPEN-CONVERTER": DeviceProfile(
        profile_id="CANOPEN-CONVERTER",
        title="CANopen power converter",
        required_objects=(0x1000, 0x1001, 0x1018, 0x6040, 0x6041),
        prohibited_write_objects=(0x1000, 0x1018),
        safety_critical=True,
    ),
}


def get_device_profile(profile_id: str) -> DeviceProfile:
    try:
        return DEVICE_PROFILE_REGISTRY[profile_id.upper()]
    except KeyError as exc:
        raise KeyError(f"unknown device profile: {profile_id}") from exc
