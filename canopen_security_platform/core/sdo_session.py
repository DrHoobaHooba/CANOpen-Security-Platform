"""Stateful CANopen SDO transfer primitives."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
import struct
import time
from typing import Optional

import can


class SDOAbortCode(IntEnum):
    TOGGLE_NOT_ALTERNATED = 0x05030000
    SDO_PROTOCOL_TIMED_OUT = 0x05040000
    COMMAND_SPECIFIER_INVALID = 0x05040001
    BLOCK_SIZE_INVALID = 0x05040002
    INVALID_SEQUENCE_NUMBER = 0x05040003
    CRC_INVALID = 0x05040004
    OUT_OF_MEMORY = 0x05040005
    UNSUPPORTED_ACCESS = 0x06010000
    OBJECT_WRITE_ONLY = 0x06010001
    OBJECT_READ_ONLY = 0x06010002
    OBJECT_NOT_IN_DICTIONARY = 0x06020000
    OBJECT_NOT_MAPPABLE = 0x06040041
    PDO_LENGTH_MISMATCH = 0x06040043
    PARAMETER_LENGTH_TOO_HIGH = 0x06070012
    PARAMETER_LENGTH_TOO_LOW = 0x06070013
    SUBINDEX_NOT_EXIST = 0x06090011
    VALUE_RANGE_TOO_HIGH = 0x06090030
    VALUE_RANGE_TOO_LOW = 0x06090031
    GENERAL_ERROR = 0x08000000


@dataclass(frozen=True)
class SDOResponse:
    command: int
    index: int
    subindex: int
    data: bytes
    aborted: bool
    abort_code: Optional[int] = None
    toggle: Optional[int] = None
    last_segment: Optional[bool] = None


class SDOTerminationError(RuntimeError):
    pass


class SDOStateError(RuntimeError):
    pass


def crc16_ccitt(data: bytes) -> int:
    """CANopen block-transfer CRC16 using the CCITT polynomial."""
    crc = 0
    for byte in bytes(data):
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


class SDOBlockTransfer:
    """Track sequence, ACK, end, and CRC state for a block SDO transfer."""

    def __init__(
        self,
        node_id: int,
        index: int,
        subindex: int,
        size: Optional[int] = None,
        crc: bool = False,
    ) -> None:
        if not 1 <= node_id <= 127:
            raise ValueError("node_id must be 1-127")
        if not 0 <= index <= 0xFFFF:
            raise ValueError("index must be 16-bit")
        if not 0 <= subindex <= 0xFF:
            raise ValueError("subindex must be 8-bit")
        if size is not None and not 0 <= size <= 0xFFFFFFFF:
            raise ValueError("block size must be 32-bit")

        self.node_id = node_id
        self.index = index
        self.subindex = subindex
        self.size = size
        self.crc_enabled = crc
        self.sequence = 0
        self.received = bytearray()
        self.complete = False
        self.block_acknowledged = 0
        self.tx_cob_id = 0x600 + node_id
        self.rx_cob_id = 0x580 + node_id

    def initiate_download(self) -> can.Message:
        if self.complete or self.sequence != 0:
            raise SDOStateError("block download transfer already started")
        command = 0xC1 if self.crc_enabled else 0xC0
        size = self.size or 0
        payload = struct.pack("<BHBI", command, self.index, self.subindex, size)
        return can.Message(
            arbitration_id=self.tx_cob_id,
            data=payload,
            is_extended_id=False,
        )

    def initiate_upload(self) -> can.Message:
        if self.complete or self.sequence != 0:
            raise SDOStateError("block upload transfer already started")
        command = 0xA1 if self.crc_enabled else 0xA0
        payload = struct.pack("<BHB", command, self.index, self.subindex)
        payload = payload + b"\x00" * (8 - len(payload))
        return can.Message(
            arbitration_id=self.tx_cob_id,
            data=payload,
            is_extended_id=False,
        )

    def download_block(
        self,
        segments: list[bytes],
        last: bool = False,
    ) -> list[can.Message]:
        if self.complete:
            raise SDOStateError("block transfer is complete")
        if not 1 <= len(segments) <= 127:
            raise ValueError("a block download may contain 1-127 segments")

        frames: list[can.Message] = []
        for offset, data in enumerate(segments):
            if not 1 <= len(data) <= 7:
                raise ValueError("block segment payload must contain 1-7 bytes")
            self.sequence += 1
            if self.sequence > 127:
                raise SDOStateError("block sequence number overflow")
            is_last = last and offset == len(segments) - 1
            sequence = self.sequence | (0x80 if is_last else 0)
            if is_last:
                padding = 7 - len(data)
                payload = bytes([sequence]) + bytes(data) + b"\x00" * padding
                payload = bytearray(payload)
                payload[0] = sequence
            else:
                payload = bytes([sequence]) + bytes(data) + b"\x00" * (7 - len(data))
            frames.append(
                can.Message(
                    arbitration_id=self.tx_cob_id,
                    data=bytes(payload),
                    is_extended_id=False,
                )
            )
            self.received.extend(data)
            if is_last:
                self.complete = True
        return frames

    def acknowledge_download(self, acknowledged_sequence: int) -> can.Message:
        if not 1 <= acknowledged_sequence <= 127:
            raise ValueError("acknowledged sequence must be 1-127")
        if acknowledged_sequence > self.sequence:
            raise SDOStateError("ACK sequence exceeds transmitted sequence")
        self.block_acknowledged = acknowledged_sequence
        payload = bytes([0xA2, acknowledged_sequence, 0, 0, 0, 0, 0, 0])
        return can.Message(
            arbitration_id=self.rx_cob_id,
            data=payload,
            is_extended_id=False,
        )

    def end_download(self, crc: Optional[int] = None) -> can.Message:
        if not self.complete:
            raise SDOStateError("final block segment was not sent")
        actual_crc = crc16_ccitt(bytes(self.received)) if crc is None else crc
        if not 0 <= actual_crc <= 0xFFFF:
            raise ValueError("CRC must be 16-bit")
        payload = bytes([0xC3]) + struct.pack("<H", actual_crc) + b"\x00" * 5
        return can.Message(
            arbitration_id=self.tx_cob_id,
            data=payload,
            is_extended_id=False,
        )

    def upload_block_request(self, block_size: int) -> can.Message:
        if not 1 <= block_size <= 127:
            raise ValueError("block size must be 1-127")
        payload = bytes([0xA3, block_size, 0, 0, 0, 0, 0, 0])
        return can.Message(
            arbitration_id=self.tx_cob_id,
            data=payload,
            is_extended_id=False,
        )

    def parse_block_response(self, message: can.Message) -> dict:
        data = bytes(message.data)
        if len(data) != 8:
            raise SDOStateError("block SDO response must contain exactly 8 bytes")
        command = data[0]
        if command == 0x80:
            return {
                "aborted": True,
                "abort_code": int.from_bytes(data[4:8], "little"),
            }
        if command & 0x80:
            sequence = command & 0x7F
            last = bool(command & 0x80)
            return {
                "aborted": False,
                "sequence": sequence,
                "last": last,
                "data": data[1:],
            }
        if command in (0xA2, 0xA3):
            return {
                "aborted": False,
                "acknowledged_sequence": data[1],
                "block_size": data[2],
                "command": command,
            }
        if command == 0xC2:
            return {
                "aborted": False,
                "block_size": data[1],
                "server_crc": int.from_bytes(data[2:4], "little"),
            }
        return {
            "aborted": False,
            "command": command,
            "data": data[1:],
        }


class SDOTransfer:
    """Build and track one expedited or segmented SDO transfer."""

    def __init__(self, node_id: int, index: int, subindex: int = 0) -> None:
        if not 1 <= node_id <= 127:
            raise ValueError("node_id must be 1-127")
        if not 0 <= index <= 0xFFFF:
            raise ValueError("index must be 16-bit")
        if not 0 <= subindex <= 0xFF:
            raise ValueError("subindex must be 8-bit")
        self.node_id = node_id
        self.index = index
        self.subindex = subindex
        self.rx_cob_id = 0x580 + node_id
        self.tx_cob_id = 0x600 + node_id
        self.toggle = 0
        self.started = False
        self.complete = False

    def expedited_download(self, data: bytes) -> can.Message:
        if len(data) > 4:
            raise ValueError("expedited downloads are limited to 4 bytes")
        if self.started:
            raise SDOStateError("transfer already started")
        padded = bytes(data) + b"\x00" * (4 - len(data))
        command = 0x23 | ((4 - len(data)) << 2)
        payload = struct.pack("<BBB", command, self.index & 0xFF, self.index >> 8)
        payload += bytes([self.subindex]) + padded
        self.started = True
        return can.Message(
            arbitration_id=self.tx_cob_id,
            data=payload,
            is_extended_id=False,
        )

    def expedited_upload(self) -> can.Message:
        if self.started:
            raise SDOStateError("transfer already started")
        payload = struct.pack("<BHB", 0x40, self.index, self.subindex)
        payload = payload + b"\x00" * (8 - len(payload))
        self.started = True
        return can.Message(
            arbitration_id=self.tx_cob_id,
            data=payload,
            is_extended_id=False,
        )

    def download_segment(self, data: bytes, last: bool = False) -> can.Message:
        if not self.started:
            raise SDOStateError("segmented transfer was not initiated")
        if not 1 <= len(data) <= 7:
            raise ValueError("segment payload must contain 1-7 bytes")
        padding_bytes = 7 - len(data)
        if last:
            n = padding_bytes
            command = 0x01 | (n << 1) | (self.toggle << 4)
        else:
            command = 0x00 | (self.toggle << 4)
        payload = bytes([command]) + bytes(data) + b"\x00" * padding_bytes
        self.toggle ^= 1
        if last:
            self.complete = True
        return can.Message(
            arbitration_id=self.tx_cob_id,
            data=payload,
            is_extended_id=False,
        )

    def initiate_segmented_download(self, size: int) -> can.Message:
        if size < 5:
            raise ValueError("use expedited download for payloads smaller than 5 bytes")
        if self.started:
            raise SDOStateError("transfer already started")
        command = 0x21
        payload = struct.pack("<BHB I", command, self.index, self.subindex, size)
        self.started = True
        return can.Message(
            arbitration_id=self.tx_cob_id,
            data=payload,
            is_extended_id=False,
        )

    def upload_segment_request(self) -> can.Message:
        if not self.started:
            raise SDOStateError("segmented upload was not initiated")
        command = 0x60 | (self.toggle << 4)
        payload = bytes([command]) + b"\x00" * 7
        self.toggle ^= 1
        return can.Message(
            arbitration_id=self.tx_cob_id,
            data=payload,
            is_extended_id=False,
        )

    def abort(self, abort_code: int) -> can.Message:
        payload = struct.pack("<BHBI", 0x80, self.index, self.subindex, abort_code)
        self.complete = True
        return can.Message(
            arbitration_id=self.tx_cob_id,
            data=payload,
            is_extended_id=False,
        )

    @staticmethod
    def initiate_block_download(
        node_id: int,
        index: int,
        subindex: int,
        size: int,
        crc: bool = False,
    ) -> can.Message:
        if not 1 <= node_id <= 127:
            raise ValueError("node_id must be 1-127")
        command = 0xC1 if crc else 0xC0
        payload = struct.pack("<BHBI", command, index, subindex, size)
        return can.Message(
            arbitration_id=0x600 + node_id,
            data=payload,
            is_extended_id=False,
        )

    @staticmethod
    def initiate_block_upload(
        node_id: int,
        index: int,
        subindex: int,
        crc: bool = False,
    ) -> can.Message:
        if not 1 <= node_id <= 127:
            raise ValueError("node_id must be 1-127")
        command = 0xA0 | (1 if crc else 0)
        payload = struct.pack("<BHB", command, index, subindex)
        payload = payload + b"\x00" * (8 - len(payload))
        return can.Message(
            arbitration_id=0x600 + node_id,
            data=payload,
            is_extended_id=False,
        )

    @staticmethod
    def parse_response(message: can.Message) -> SDOResponse:
        if not message.is_extended_id and len(message.data) != 8:
            raise SDOStateError("SDO response must contain exactly 8 bytes")
        data = bytes(message.data)
        command = data[0]
        if command == 0x80:
            if len(data) != 8:
                raise SDOStateError("aborted SDO response must contain 8 bytes")
            index = int.from_bytes(data[1:3], "little")
            subindex = data[3]
            abort_code = int.from_bytes(data[4:8], "little")
            return SDOResponse(
                command=command,
                index=index,
                subindex=subindex,
                data=b"",
                aborted=True,
                abort_code=abort_code,
            )

        index = int.from_bytes(data[1:3], "little")
        subindex = data[3]
        cs = command & 0xE0
        if cs == 0x40:
            expedited = bool(command & 0x02)
            if expedited:
                n = (command >> 2) & 0x03
                return SDOResponse(
                    command=command,
                    index=index,
                    subindex=subindex,
                    data=data[4:8-n],
                    aborted=False,
                )
            return SDOResponse(
                command=command,
                index=index,
                subindex=subindex,
                data=data[4:],
                aborted=False,
            )
        if cs == 0x00:
            toggle = (command >> 4) & 1
            last_segment = bool(command & 0x01)
            n = (command >> 1) & 0x07 if last_segment else 0
            return SDOResponse(
                command=command,
                index=index,
                subindex=subindex,
                data=data[1:8 - n] if last_segment else data[1:],
                aborted=False,
                toggle=toggle,
                last_segment=last_segment,
            )
        return SDOResponse(
            command=command,
            index=index,
            subindex=subindex,
            data=data[4:],
            aborted=False,
        )
