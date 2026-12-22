"""Stateful CANopen DS305 LSS configuration primitives."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
import struct
from typing import Iterable, Optional

import can


class LSSState(IntEnum):
    WAITING = 0
    CONFIGURATION = 1
    IDENTIFICATION = 2


@dataclass(frozen=True)
class LSSIdentity:
    vendor_id: int
    product_code: int
    revision_number: int
    serial_number: int

    def __post_init__(self) -> None:
        for name in (
            "vendor_id",
            "product_code",
            "revision_number",
            "serial_number",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF:
                raise ValueError(f"{name} must be an unsigned 32-bit integer")

    def tuple(self) -> tuple[int, int, int, int]:
        return (
            self.vendor_id,
            self.product_code,
            self.revision_number,
            self.serial_number,
        )


class LSSError(RuntimeError):
    pass


class LSSStateError(LSSError):
    pass


class LSSSession:
    """Model LSS global/selective/configuration state and frame construction."""

    MASTER_REQUEST = 0x7E4
    SLAVE_RESPONSE = 0x7E5

    def __init__(self, node_id: Optional[int] = None) -> None:
        if node_id is not None and not 1 <= node_id <= 127:
            raise ValueError("node_id must be 1-127")
        self.node_id = node_id
        self.state = LSSState.WAITING
        self.selected_identity: Optional[LSSIdentity] = None

    @staticmethod
    def _frame(command: int, parameters: bytes = b"", response: bool = False) -> can.Message:
        if not 0 <= command <= 0xFF:
            raise ValueError("LSS command must be 8-bit")
        if len(parameters) > 7:
            raise ValueError("LSS parameters must contain at most 7 bytes")
        payload = bytes([command]) + bytes(parameters)
        payload = payload.ljust(8, b"\x00")
        return can.Message(
            arbitration_id=0x7E5 if response else 0x7E4,
            data=payload,
            is_extended_id=False,
        )

    def switch_mode_global(self, enter_configuration: bool) -> can.Message:
        frame = self._frame(0x04, bytes([1 if enter_configuration else 0]))
        self.state = LSSState.CONFIGURATION if enter_configuration else LSSState.WAITING
        if not enter_configuration:
            self.selected_identity = None
        return frame

    def enter_configuration(self) -> can.Message:
        return self.switch_mode_global(True)

    def exit_configuration(self) -> can.Message:
        return self.switch_mode_global(False)

    def switch_selective_vendor_id(self, vendor_id: int) -> can.Message:
        self._require_configuration()
        self._validate_u32(vendor_id, "vendor_id")
        self.state = LSSState.IDENTIFICATION
        return self._frame(0x40, struct.pack("<I", vendor_id))

    def switch_selective_product_code(self, product_code: int) -> can.Message:
        self._require_configuration()
        self._validate_u32(product_code, "product_code")
        return self._frame(0x41, struct.pack("<I", product_code))

    def switch_selective_revision(self, revision_number: int) -> can.Message:
        self._require_configuration()
        self._validate_u32(revision_number, "revision_number")
        return self._frame(0x42, struct.pack("<I", revision_number))

    def switch_selective_serial(self, serial_number: int) -> can.Message:
        self._require_configuration()
        self._validate_u32(serial_number, "serial_number")
        return self._frame(0x43, struct.pack("<I", serial_number))

    def identify_remote_slave(self) -> can.Message:
        self._require_configuration()
        self.state = LSSState.IDENTIFICATION
        return self._frame(0x44)

    def identify_non_configured_remote_slave(self) -> can.Message:
        self._require_configuration()
        self.state = LSSState.IDENTIFICATION
        return self._frame(0x4B)

    def configure_node_id(self, node_id: int) -> can.Message:
        self._require_configuration()
        if not 1 <= node_id <= 127:
            raise ValueError("node_id must be 1-127")
        frame = self._frame(0x11, bytes([node_id]))
        self.node_id = node_id
        return frame

    def configure_bitrate(self, table_selector: int) -> can.Message:
        self._require_configuration()
        if not 0 <= table_selector <= 255:
            raise ValueError("table_selector must be 8-bit")
        return self._frame(0x13, bytes([table_selector]))

    def activate_bitrate(self, switch_delay_ms: int) -> can.Message:
        self._require_configuration()
        if not 0 <= switch_delay_ms <= 0xFFFFFFFF:
            raise ValueError("switch_delay_ms must be 32-bit")
        # DS305 uses two 16-bit delay values. The first is in milliseconds.
        return self._frame(0x15, struct.pack("<HH", switch_delay_ms, switch_delay_ms))

    def store_configuration(self) -> can.Message:
        self._require_configuration()
        return self._frame(0x17)

    def inquire_identity_vendor(self) -> can.Message:
        self._require_configuration()
        return self._frame(0x5A)

    def inquire_identity_product(self) -> can.Message:
        self._require_configuration()
        return self._frame(0x5B)

    def inquire_identity_revision(self) -> can.Message:
        self._require_configuration()
        return self._frame(0x5C)

    def inquire_identity_serial(self) -> can.Message:
        self._require_configuration()
        return self._frame(0x5D)

    def inquire_node_id(self) -> can.Message:
        self._require_configuration()
        return self._frame(0x5E)

    def select_identity(self, identity: LSSIdentity) -> list[can.Message]:
        self._require_configuration()
        self.state = LSSState.IDENTIFICATION
        self.selected_identity = identity
        return [
            self.switch_selective_vendor_id(identity.vendor_id),
            self.switch_selective_product_code(identity.product_code),
            self.switch_selective_revision(identity.revision_number),
            self.switch_selective_serial(identity.serial_number),
        ]

    def fastscan_frames(
        self,
        identity: LSSIdentity,
        mask: int = 0xFFFFFFFF,
    ) -> list[can.Message]:
        """Create a deterministic LSS fastscan selection sequence."""
        if not 0 <= mask <= 0xFFFFFFFF:
            raise ValueError("fastscan mask must be 32-bit")
        fields = (
            (0x4C, identity.vendor_id),
            (0x4D, identity.product_code),
            (0x4E, identity.revision_number),
            (0x4F, identity.serial_number),
        )
        frames: list[can.Message] = []
        for command, value in fields:
            for bit_index in range(32):
                if mask & (1 << bit_index):
                    value_bit = (value >> bit_index) & 1
                    frames.append(
                        self._frame(command, struct.pack("<IB", bit_index, value_bit))
                    )
        return frames

    def parse_response(self, message: can.Message) -> dict:
        if message.arbitration_id not in (self.MASTER_REQUEST, self.SLAVE_RESPONSE):
            raise LSSError("frame is not an LSS request/response")
        data = bytes(message.data)
        if len(data) != 8:
            raise LSSError("LSS frame must contain exactly 8 bytes")
        command = data[0]
        if command in (0x5A, 0x5B, 0x5C, 0x5D):
            value = struct.unpack("<I", data[1:5])[0]
            return {"command": command, "identity_value": value}
        if command == 0x5E:
            return {"command": command, "node_id": data[1]}
        if command == 0x7F:
            return {"command": command, "error": data[1], "specific": data[2]}
        return {"command": command, "parameters": data[1:].hex()}

    def _require_configuration(self) -> None:
        if self.state not in (LSSState.CONFIGURATION, LSSState.IDENTIFICATION):
            raise LSSStateError(
                "LSS_SWITCH_MODE_GLOBAL_CONFIGURATION must be active"
            )

    @staticmethod
    def _validate_u32(value: int, name: str) -> None:
        if not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF:
            raise ValueError(f"{name} must be an unsigned 32-bit integer")
