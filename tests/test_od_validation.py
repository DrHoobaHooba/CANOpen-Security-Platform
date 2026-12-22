import pytest

from canopen_security_platform.od.runtime_od import RuntimeObjectDictionary
from canopen_security_platform.od.validator import ObjectDictionaryValidator


class Subentry:
    def __init__(
        self,
        access_type="rw",
        min_value=None,
        max_value=None,
        default=None,
    ):
        self.access_type = access_type
        self.min = min_value
        self.max = max_value
        self.default = default


class SimpleOD(dict):
    @property
    def indices(self):
        return list(self.keys())


def test_validator_accepts_valid_od():
    od = SimpleOD({
        0x1000: {0: Subentry(access_type="ro", default=0x1234)},
        0x2000: {0: Subentry(access_type="rw", min_value=0, max_value=255, default=1)},
    })
    issues = ObjectDictionaryValidator().validate(od)

    assert issues == []


def test_validator_rejects_bad_access_and_ranges():
    od = SimpleOD({
        0x2000: {
            0: Subentry(access_type="invalid", min_value=100, max_value=10),
        }
    })
    issues = ObjectDictionaryValidator().validate(od)
    codes = {issue.code for issue in issues}

    assert "invalid_access" in codes
    assert "min_greater_than_max" in codes
    with pytest.raises(ValueError):
        ObjectDictionaryValidator().validate_or_raise(od)


def test_validator_rejects_recursive_pdo_mapping():
    od = SimpleOD({
        0x1600: {
            0: Subentry(default=1),
            1: Subentry(default=(0x1600 << 16) | (0 << 8) | 8),
        }
    })
    issues = ObjectDictionaryValidator().validate(od)

    assert any(issue.code == "recursive_pdo_mapping" for issue in issues)


def test_runtime_snapshot_diff_and_rollback():
    runtime = RuntimeObjectDictionary()
    runtime.nodes[10] = SimpleOD({
        0x2000: {0: Subentry(default=1)},
    })
    runtime.node_values[10] = {(0x2000, 0): 1}

    runtime.snapshot(10)
    runtime.set_value(10, 0x2000, 0, 2, source="test")
    runtime.set_value(10, 0x2001, 0, 3, source="test")

    diff = runtime.diff_from_snapshot(10)
    assert diff["changed"]["2000:00"]["before"] == 1
    assert diff["changed"]["2000:00"]["after"] == 2
    assert diff["added"] == {"2001:00": 3}

    runtime.rollback_snapshot(10)
    assert runtime.get_value(10, 0x2000, 0) == 1
    assert runtime.get_value(10, 0x2001, 0, default=None) is None
