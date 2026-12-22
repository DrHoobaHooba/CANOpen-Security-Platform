"""CANopen protocol models for PDO, NMT, SYNC, EMCY, and LSS frames."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
import struct
from typing import Iterable, Optional

import can


class NMTState(IntEnum):
    INITIALISING = 0
    STOPPED = 4
    OPERATIONAL = 5
    PRE_OPERATIONAL = 127


class NMTCommand(IntEnum):
    START = 1
    STOP = 2
    PRE_OPERATIONAL = 128
    RESET_NODE = 129
    RESET_COMMUNICATION = 130


class LSSCommand(IntEnum):
    SWITCH_GLOBAL_MODE = 0x04
    SWITCH_SELECTIVE_VENDOR_ID = 64
    SWITCH_SELECTIVE_PRODUCT_CODE = 65
    SWITCH_SELECTIVE_REVISION = 66
    SWITCH_SELECTIVE_SERIAL = 67
    IDENTIFY_REMOTE_SLAVE = 70
    IDENTIFY_NON_CONFIGURED_REMOTE_SLAVE = 71
    CONFIGURE_NODE_ID = 17
    CONFIGURE_BIT_TIMING = 19
    ACTIVATE_NEW_BAUDRATE = 21
    STORE_CONFIGURATION = 23
    INQUIRE_IDENTITY_VENDOR = 90
    INQUIRE_IDENTITY_PRODUCT = 91
    INQUIRE_IDENTITY_REVISION = 92
    INQUIRE_IDENTITY_SERIAL = 93
    INQUIRE_NODE_ID = 94


@dataclass(frozen=True)
class MappingEntry:
    index: int
    subindex: int
    data_length: int

    def __post_init__(self) -> None:
        if not 0 <= self.index <= 0xFFFF:
            raise ValueError("PDO mapping index must be 16-bit")
        if not 0 <= self.subindex <= 0xFF:
            raise ValueError("PDO mapping subindex must be 8-bit")
        if not 1 <= self.data_length <= 64:
            raise ValueError("PDO mapping length must be 1-64 bits")

    def encode(self) -> int:
        return (
            (self.index << 16)
            | (self.subindex << 8)
            | self.data_length
        )

    @classmethod
    def decode(cls, value: int) -> "MappingEntry":
        if not 0 <= value <= 0xFFFFFFFF:
            raise ValueError("PDO mapping entry must be 32-bit")
        return cls(
            index=(value >> 16) & 0xFFFF,
            subindex=(value >> 8) & 0xFF,
            data_length=value & 0xFF,
        )


@dataclass(frozen=True)
class PDOParameters:
    cob_id: int
    transmission_type: int = 255
    inhibit_time: int = 0
    event_timer: int = 0

    def __post_init__(self) -> None:
        if not 0 <= self.cob_id <= 0x1FFFFFFF:
            raise ValueError("PDO COB-ID must be 11-bit or 29-bit")
        if not 0 <= self.transmission_type <= 255:
            raise ValueError("PDO transmission type must be 8-bit")
        if not 0 <= self.inhibit_time <= 0xFFFF:
            raise ValueError("PDO inhibit time must be 16-bit")
        if not 0 <= self.event_timer <= 0xFFFF:
            raise ValueError("PDO event timer must be 16-bit")


class PDOModel:
    """Create and validate CAN frames for one RPDO or TPDO."""

    @staticmethod
    def validate_mapping(entries: Iterable[MappingEntry], fd: bool = False) -> int:
        entries = list(entries)
        total_bits = sum(entry.data_length for entry in entries)
        if total_bits == 0:
            raise ValueError("PDO mapping cannot be empty")
        maximum = 64 if fd else 64
        if total_bits > maximum:
            raise ValueError(f"PDO mapping is {total_bits} bits; maximum is {maximum}")
        return total_bits

    @staticmethod
    def build_message(cob_id: int, payload: bytes, fd: bool = False) -> can.Message:
        if not 0 <= cob_id <= (0x1FFFFFFF if fd else 0x7FF):
            raise ValueError("PDO COB-ID is outside the selected CAN ID range")
        allowed_length = 64 if fd else 8
        if len(payload) > allowed_length:
            raise ValueError("PDO payload exceeds selected CAN frame size")
        if not fd and len(payload) not in range(0, 9):
            raise ValueError("classic CAN PDO payload must contain 0-8 bytes")
        return can.Message(
            arbitration_id=cob_id,
            data=bytes(payload),
            is_extended_id=cob_id > 0x7FF,
            is_fd=fd,
        )


class NMTModel:
    """Validate and construct NMT commands and heartbeats."""

    @staticmethod
    def build_command(command: NMTCommand, node_id: int = 0) -> can.Message:
        if not 0 <= node_id <= 127:
            raise ValueError("NMT node ID must be 0-127")
        if not isinstance(command, NMTCommand):
            raise TypeError("command must be an NMTCommand")
        return can.Message(
            arbitration_id=0x000,
            data=bytes([int(command), node_id]),
            is_extended_id=False,
        )

    @staticmethod
    def validate_transition(old: NMTState, new: NMTState) -> bool:
        if old == NMTState.INITIALISING:
            return new in (NMTState.PRE_OPERATIONAL,)
        if old == NMTState.PRE_OPERATIONAL:
            return new in (NMTState.OPERATIONAL, NMTState.STOPPED)
        if old == NMTState.OPERATIONAL:
            return new in (
                NMTState.PRE_OPERATIONAL,
                NMTState.STOPPED,
                NMTState.INITIALISING,
            )
        if old == NMTState.STOPPED:
            return new in (NMTState.PRE_OPERATIONAL, NMTState.OPERATIONAL)
        return False

    @staticmethod
    def build_heartbeat(node_id: int, state: NMTState) -> can.Message:
        if not 1 <= node_id <= 127:
            raise ValueError("heartbeat node ID must be 1-127")
        return can.Message(
            arbitration_id=0x700 + node_id,
            data=bytes([int(state)]),
            is_extended_id=False,
        )


class SYNCModel:
    """Construct and validate SYNC frames."""

    @staticmethod
    def build(counter: Optional[int] = None) -> can.Message:
        if counter is None:
            payload = b""
        else:
            if not 0 <= counter <= 0xFF:
                raise ValueError("SYNC counter must be 8-bit")
            payload = bytes([counter])
        return can.Message(
            arbitration_id=0x080,
            data=payload,
            is_extended_id=False,
        )


class EMCYModel:
    """Construct EMCY frames with well-defined 8-byte payload layout."""

    @staticmethod
    def build(
        node_id: int,
        error_code: int,
        error_register: int,
        manufacturer: bytes = b"\x00\x00\x00\x00\x00",
    ) -> can.Message:
        if not 1 <= node_id <= 127:
            raise ValueError("EMCY node ID must be 1-127")
        if not 0 <= error_code <= 0xFFFF:
            raise ValueError("EMCY error code must be 16-bit")
        if not 0 <= error_register <= 0xFF:
            raise ValueError("EMCY error register must be 8-bit")
        if len(manufacturer) != 5:
            raise ValueError("EMCY manufacturer-specific field must contain 5 bytes")
        payload = struct.pack("<HB", error_code, error_register) + manufacturer
        return can.Message(
            arbitration_id=0x080 + node_id,
            data=payload,
            is_extended_id=False,
        )


class LSSModel:
    """Construct well-formed DS305 LSS command frames."""

    @staticmethod
    def build(command: LSSCommand, parameters: bytes = b"", switch_mode: bool = False) -> can.Message:
        if not isinstance(command, LSSCommand):
            raise TypeError("command must be an LSSCommand")
        if len(parameters) > 7:
            raise ValueError("LSS parameters must contain at most 7 bytes")
        payload = bytes([int(command)]) + bytes(parameters)
        payload = payload.ljust(8, b"\x00")
        return can.Message(
            arbitration_id=0x7E5 if switch_mode else 0x7E4,
            data=payload,
            is_extended_id=False,
        )


class CANFDModel:
    """Create CAN FD frames and validate CANopen payload boundaries."""

    @staticmethod
    def build(arbitration_id: int, payload: bytes, extended_id: bool = False) -> can.Message:
        if not 0 <= len(payload) <= 64:
            raise ValueError("CAN FD payload must contain 0-64 bytes")
        max_id = 0x1FFFFFFF if extended_id else 0x7FF
        if not 0 <= arbitration_id <= max_id:
            raise ValueError("CAN FD arbitration ID is outside the selected ID range")
        allowed_lengths = (0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64)
        if len(payload) not in allowed_lengths:
            raise ValueError(
                f"CAN FD payload length {len(payload)} is not a valid DLC payload"
            )
        return can.Message(
            arbitration_id=arbitration_id,
            data=bytes(payload),
            is_extended_id=extended_id,
            is_fd=True,
        )


class SRDOModel:
    """Construct safety-related data-object frames with explicit freshness fields."""

    @staticmethod
    def build(
        cob_id: int,
        data: bytes,
        counter: int,
        crc: int = 0,
    ) -> can.Message:
        if not 0 <= cob_id <= 0x7FF:
            raise ValueError("SRDO COB-ID must be an 11-bit identifier")
        if not 0 <= len(data) <= 64:
            raise ValueError("SRDO payload must contain 0-64 bytes")
        if not 0 <= counter <= 0xFFFF:
            raise ValueError("SRDO counter must be 16-bit")
        if not 0 <= crc <= 0xFFFFFFFF:
            raise ValueError("SRDO CRC must be 32-bit")
        payload = bytes(data).ljust(7, b"\x00")[:7]
        payload += struct.pack("<HB I", counter, 0, crc)
        allowed_lengths = (0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64)
        payload = payload.ljust(
            next((length for length in allowed_lengths if length >= len(payload)), 64),
            b"\x00",
        )
        return CANFDModel.build(cob_id, payload)

