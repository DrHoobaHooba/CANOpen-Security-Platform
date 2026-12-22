import pytest

from canopen_security_platform.od.runtime_od import PDOChannel, RuntimeObjectDictionary


class SimpleOD(dict):
    @property
    def indices(self):
        return list(self.keys())


def test_pdo_channel_dataclass_validation():
    channel = PDOChannel(
        kind="RPDO",
        number=1,
        communication_index=0x1400,
        mapping_index=0x1600,
        cob_id=0x200,
        transmission_type=1,
        mappings=(0x20000010,),
    )
    assert channel.kind == "RPDO"
    assert channel.mappings == (0x20000010,)

    with pytest.raises(ValueError):
        PDOChannel(
            kind="INVALID",
            number=1,
            communication_index=0x1400,
            mapping_index=0x1600,
        )


def test_discover_rpdo_and_tpdo_channels():
    runtime = RuntimeObjectDictionary()
    runtime.nodes[10] = SimpleOD({
        0x1400: {},
        0x1600: {},
        0x1800: {},
        0x1A00: {},
    })
    runtime.node_values[10] = {
        (0x1400, 1): 0x20A,
        (0x1400, 2): 1,
        (0x1600, 0): 2,
        (0x1600, 1): 0x20000010,
        (0x1600, 2): 0x20010008,
        (0x1800, 1): 0x180A,
        (0x1800, 2): 255,
        (0x1800, 3): 100,
        (0x1800, 5): 500,
        (0x1A00, 0): 1,
        (0x1A00, 1): 0x60010020,
    }

    channels = runtime.discover_pdo_channels(10)

    rpdo = channels[("RPDO", 1)]
    assert rpdo.cob_id == 0x20A
    assert rpdo.transmission_type == 1
    assert rpdo.mappings == (0x20000010, 0x20010008)

    tpdo = channels[("TPDO", 1)]
    assert tpdo.cob_id == 0x180A
    assert tpdo.inhibit_time == 100
    assert tpdo.event_timer == 500


def test_validate_pdo_channel_mapping():
    runtime = RuntimeObjectDictionary()
    runtime.nodes[10] = SimpleOD({0x1400: {}, 0x1600: {}})
    runtime.node_values[10] = {
        (0x1400, 1): 0x20A,
        (0x1400, 2): 1,
        (0x1600, 0): 2,
        (0x1600, 1): 0x20000000,
        (0x1600, 2): 0x16000040,
    }
    runtime.discover_pdo_channels(10)

    issues = runtime.validate_pdo_channel(10, "RPDO", 1)
    assert any("zero length" in issue for issue in issues)
    assert any("recursive mapping" in issue for issue in issues)
