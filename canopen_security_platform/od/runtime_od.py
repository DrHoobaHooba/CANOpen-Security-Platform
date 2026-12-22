"""In-memory object-dictionary snapshots and local modification tracking."""

from datetime import datetime, timezone
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Optional, Tuple


@dataclass(frozen=True)
class PDOChannel:
    """One runtime RPDO or TPDO communication/mapping channel."""

    kind: str
    number: int
    communication_index: int
    mapping_index: int
    cob_id: Optional[int] = None
    transmission_type: Optional[int] = None
    inhibit_time: Optional[int] = None
    event_timer: Optional[int] = None
    mappings: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if self.kind not in ("RPDO", "TPDO"):
            raise ValueError("PDO kind must be RPDO or TPDO")
        if not 1 <= self.number <= 512:
            raise ValueError("PDO number must be 1-512")
        if not 0 <= self.communication_index <= 0xFFFF:
            raise ValueError("PDO communication index must be 16-bit")
        if not 0 <= self.mapping_index <= 0xFFFF:
            raise ValueError("PDO mapping index must be 16-bit")
        if self.cob_id is not None and not 0 <= self.cob_id <= 0x1FFFFFFF:
            raise ValueError("PDO COB-ID must be 11-bit or 29-bit")
        if self.transmission_type is not None and not 0 <= self.transmission_type <= 255:
            raise ValueError("PDO transmission type must be 8-bit")


class RuntimeObjectDictionary:
    """Track local OD snapshots without issuing SDO requests to a device."""

    def __init__(self) -> None:
        self.nodes: Dict[int, Any] = {}
        self.node_values: Dict[int, Dict[Tuple[int, int], Any]] = {}
        self.modifications: Dict[int, list] = {}
        self.sync_status: Dict[int, Dict[str, Any]] = {}
        self.baselines: Dict[int, Dict[Tuple[int, int], Any]] = {}
        self.pdo_channels: Dict[int, Dict[Tuple[str, int], PDOChannel]] = {}

    def register_node(self, node: Any, sync_on_register: bool = False) -> Any:
        node_id = getattr(node, "node_id", None)
        object_dictionary = getattr(node, "object_dictionary", None)
        if not isinstance(node_id, int) or not 1 <= node_id <= 127:
            raise ValueError(f"node must have a CANopen node_id from 1 to 127, got {node_id!r}")
        if object_dictionary is None:
            raise ValueError(f"node {node_id} has no object dictionary")

        self.nodes[node_id] = object_dictionary
        self.node_values.setdefault(node_id, {})
        self.modifications.setdefault(node_id, [])
        if sync_on_register:
            self.sync_from_node(node)
        return object_dictionary

    def sync_from_node(self, node: Any) -> Dict[Tuple[int, int], Any]:
        """Snapshot values already present locally; this never reads from the bus."""
        node_id = getattr(node, "node_id", None)
        if node_id not in self.nodes:
            self.register_node(node)

        object_dictionary = self.nodes[node_id]
        values = self.node_values[node_id]
        indices = getattr(object_dictionary, "indices", ())
        if callable(indices):
            indices = indices()
        if not indices and hasattr(object_dictionary, "keys"):
            indices = object_dictionary.keys()

        for raw_index in indices:
            try:
                index = int(raw_index)
                entry = object_dictionary[index]
            except (KeyError, TypeError, ValueError):
                continue

            if isinstance(entry, dict):
                subentries = entry.items()
            else:
                subentries = ((0, getattr(entry, "value", None)),)

            for raw_subindex, value in subentries:
                try:
                    subindex = int(raw_subindex)
                except (TypeError, ValueError):
                    continue
                values[(index, subindex)] = value

        self.sync_status[node_id] = {
            "synced_at": datetime.now(timezone.utc).isoformat(),
            "source": "local_object_dictionary",
            "values": len(values),
        }
        return dict(values)

    def get_value(self, node_id: int, index: int, subindex: int = 0, default: Any = None) -> Any:
        return self.node_values.get(node_id, {}).get((index, subindex), default)

    def set_value(
        self,
        node_id: int,
        index: int,
        subindex: int,
        value: Any,
        source: str = "local",
    ) -> None:
        if node_id not in self.nodes:
            raise KeyError(f"node {node_id} is not registered")
        key = (index, subindex)
        values = self.node_values.setdefault(node_id, {})
        previous = values.get(key)
        values[key] = value
        self.modifications.setdefault(node_id, []).append(
            {
                "index": index,
                "subindex": subindex,
                "old_value": previous,
                "new_value": value,
                "source": source,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        )

    def snapshot(self, node_id: int) -> Dict[Tuple[int, int], Any]:
        """Capture a restoreable baseline of all locally known node values."""
        if node_id not in self.nodes:
            raise KeyError(f"node {node_id} is not registered")
        baseline = dict(self.node_values.setdefault(node_id, {}))
        self.baselines[node_id] = dict(baseline)
        self.sync_status[node_id] = {
            "snapshot_at": datetime.now(timezone.utc).isoformat(),
            "source": "runtime_snapshot",
            "values": len(baseline),
        }
        return dict(baseline)

    def diff_from_snapshot(self, node_id: int) -> Dict[str, Any]:
        """Return changed, removed, and new values relative to a snapshot."""
        if node_id not in self.baselines:
            raise KeyError(f"node {node_id} has no snapshot")
        baseline = self.baselines[node_id]
        current = self.node_values.setdefault(node_id, {})
        changed: Dict[str, Any] = {}
        added: Dict[str, Any] = {}
        removed: Dict[str, Any] = {}

        for key, old_value in baseline.items():
            key_name = f"{key[0]:04X}:{key[1]:02X}"
            if key not in current:
                removed[key_name] = old_value
            elif current[key] != old_value:
                changed[key_name] = {"before": old_value, "after": current[key]}

        for key, value in current.items():
            if key not in baseline:
                added[f"{key[0]:04X}:{key[1]:02X}"] = value

        return {
            "changed": changed,
            "added": added,
            "removed": removed,
        }

    def rollback_snapshot(self, node_id: int) -> Dict[Tuple[int, int], Any]:
        """Restore node values to their latest snapshot."""
        if node_id not in self.baselines:
            raise KeyError(f"node {node_id} has no snapshot")
        restored = dict(self.baselines[node_id])
        self.node_values[node_id] = dict(restored)
        self.modifications.setdefault(node_id, []).append(
            {
                "action": "rollback_snapshot",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        )
        return dict(restored)

    def discover_pdo_channels(self, node_id: int) -> Dict[Tuple[str, int], PDOChannel]:
        """Discover RPDO/TPDO communication and mapping objects from runtime values."""
        if node_id not in self.nodes:
            raise KeyError(f"node {node_id} is not registered")

        values = self.node_values.setdefault(node_id, {})
        object_dictionary = self.nodes[node_id]
        indices = getattr(object_dictionary, "indices", None)
        if callable(indices):
            indices = indices()
        if indices is None:
            indices = object_dictionary.keys() if hasattr(object_dictionary, "keys") else ()

        channels: Dict[Tuple[str, int], PDOChannel] = {}
        rpdo_range = set(range(0x1400, 0x1600))
        tpdo_range = set(range(0x1800, 0x1A00))
        rpdo_map_range = set(range(0x1600, 0x1800))
        tpdo_map_range = set(range(0x1A00, 0x1C00))

        available = {int(index) for index in indices if isinstance(index, (int,))} \
            if indices else set(values)

        for comm_index in sorted(rpdo_range | tpdo_range):
            if comm_index not in available:
                continue
            if comm_index in rpdo_range:
                kind = "RPDO"
                number = comm_index - 0x1400 + 1
                mapping_index = 0x1600 + number - 1
            else:
                kind = "TPDO"
                number = comm_index - 0x1800 + 1
                mapping_index = 0x1A00 + number - 1

            cob_id = values.get((comm_index, 1))
            transmission_type = values.get((comm_index, 2))
            inhibit_time = values.get((comm_index, 3)) if kind == "TPDO" else None
            event_timer = values.get((comm_index, 5)) if kind == "TPDO" else None
            mappings: list[int] = []

            if mapping_index in available:
                mapping_count = values.get((mapping_index, 0), 0)
                if isinstance(mapping_count, int):
                    for subindex in range(1, mapping_count + 1):
                        mapping = values.get((mapping_index, subindex))
                        if isinstance(mapping, int) and mapping != 0:
                            mappings.append(mapping)

            channels[(kind, number)] = PDOChannel(
                kind=kind,
                number=number,
                communication_index=comm_index,
                mapping_index=mapping_index,
                cob_id=cob_id if isinstance(cob_id, int) else None,
                transmission_type=(
                    transmission_type if isinstance(transmission_type, int) else None
                ),
                inhibit_time=inhibit_time if isinstance(inhibit_time, int) else None,
                event_timer=event_timer if isinstance(event_timer, int) else None,
                mappings=tuple(mappings),
            )

        self.pdo_channels[node_id] = channels
        return dict(channels)

    def get_pdo_channels(
        self,
        node_id: int,
    ) -> Dict[Tuple[str, int], PDOChannel]:
        return dict(self.pdo_channels.get(node_id, {}))

    def validate_pdo_channel(
        self,
        node_id: int,
        kind: str,
        number: int,
    ) -> list[str]:
        """Return protocol-level validation errors for a discovered PDO channel."""
        channel = self.pdo_channels.get(node_id, {}).get((kind, number))
        if channel is None:
            return [f"PDO channel {kind}{number} is not discovered"]

        issues: list[str] = []
        if channel.cob_id is not None:
            disabled = bool(channel.cob_id & 0x80000000)
            cob_id = channel.cob_id & 0x1FFFFFFF
            if not disabled and cob_id > 0x7FF:
                # Valid only for nodes explicitly using 29-bit PDO COB-IDs.
                pass

        total_bits = 0
        for mapping in channel.mappings:
            mapped_index = (mapping >> 16) & 0xFFFF
            mapped_subindex = (mapping >> 8) & 0xFF
            mapped_length = mapping & 0xFF
            if mapped_length == 0:
                issues.append(
                    f"{kind}{number}: mapping 0x{mapped_index:04X}:{mapped_subindex:02X} has zero length"
                )
            if mapped_index in (0x1600, 0x1700, 0x1800, 0x1A00, 0x1B00):
                issues.append(
                    f"{kind}{number}: recursive mapping to 0x{mapped_index:04X}"
                )
            total_bits += mapped_length

        if channel.mappings and total_bits > 64:
            issues.append(
                f"{kind}{number}: mapping is {total_bits} bits, exceeding CAN FD-safe 64-bit limit"
            )
        if channel.mappings and total_bits == 0:
            issues.append(f"{kind}{number}: mapping is empty")

        if channel.transmission_type is not None:
            transmission_type = channel.transmission_type
            if transmission_type not in range(0, 256):
                issues.append(f"{kind}{number}: transmission type is outside 8-bit range")

        return issues