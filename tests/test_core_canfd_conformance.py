import pytest

from canopen_security_platform.core.conformance import (
    get_profile,
    get_device_profile,
    requirements_for,
)
from canopen_security_platform.core.protocol_models import CANFDModel, SRDOModel


def test_can_fd_payload_validation():
    frame = CANFDModel.build(0x123, b"\x01" * 64)
    assert frame.is_fd is True
    assert frame.dlc == 64

    with pytest.raises(ValueError):
        CANFDModel.build(0x123, b"\x01" * 9)


def test_srdo_model_builds_can_fd_frame():
    frame = SRDOModel.build(
        cob_id=0x180,
        data=b"\x01\x02\x03",
        counter=0x1234,
        crc=0x89ABCDEF,
    )
    assert frame.is_fd is True
    assert frame.arbitration_id == 0x180
    assert len(frame.data) in (12, 16, 20, 24, 32, 48, 64)


def test_conformance_profile_registry():
    ds301 = get_profile("DS301")
    assert ds301.profile_id == "DS301"
    assert any(requirement.requirement_id == "DS301-SDO"
               for requirement in ds301.requirements)

    ds402 = get_profile("ds402")
    assert ds402.profile_id == "DS402"

    combined = requirements_for(("DS301", "DS305", "DS402"))
    assert len(combined) >= 15

    with pytest.raises(KeyError):
        get_profile("unknown")


def test_device_profile_registry():
    traction = get_device_profile("traction")
    assert traction.profile_id == "TRACTION"
    assert traction.safety_critical is True
    assert 0x605A in traction.required_objects

    battery = get_device_profile("battery")
    assert battery.safety_critical is True


def test_expanded_device_profile_registry():
    lift = get_device_profile("CANOPEN-LIFT")
    assert 0x605A in lift.required_objects
    assert lift.safety_critical is True

    motor = get_device_profile("CANOPEN-MOTOR")
    assert 0x6071 in motor.required_objects

    bms = get_device_profile("CANOPEN-BMS")
    assert 0x2000 in bms.required_objects
    assert bms.safety_critical is True


def test_device_profile_validates_required_objects():
    class OD(dict):
        @property
        def indices(self):
            return list(self.keys())

    profile = get_device_profile("CANOPEN-MOTOR")

    incomplete = OD({
        0x1000: {},
        0x6040: {},
    })
    issues = profile.validate_object_dictionary(incomplete)
    assert any("0x6041" in issue for issue in issues)
    assert any("0x6060" in issue for issue in issues)

    complete = OD({
        index: {} for index in profile.required_objects
    })
    complete.update({
        0x1001: type("ErrorRegister", (), {"access_type": "ro"})(),
        0x1018: type("Identity", (), {"access_type": "ro"})(),
    })
    issues = profile.validate_object_dictionary(complete)
    assert issues == []
