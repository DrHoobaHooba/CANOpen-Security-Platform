"""Strict validation helpers for CANopen object dictionaries."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterable, Optional


VALID_ACCESS_TYPES = frozenset({"rw", "ro", "wo", "const"})


@dataclass(frozen=True)
class ODValidationIssue:
    severity: str
    index: Optional[int]
    subindex: Optional[int]
    code: str
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "severity": self.severity,
            "index": self.index,
            "subindex": self.subindex,
            "code": self.code,
            "message": self.message,
        }


class ObjectDictionaryValidator:
    """Validate structure and common protocol constraints of an OD."""

    def validate(self, object_dictionary: Any) -> list[ODValidationIssue]:
        issues: list[ODValidationIssue] = []
        indices = self._indices(object_dictionary)
        seen_indices: set[int] = set()

        for raw_index in indices:
            try:
                index = int(raw_index)
            except (TypeError, ValueError):
                issues.append(
                    ODValidationIssue("error", None, None, "invalid_index", "Index is not integer")
                )
                continue

            if not 0 <= index <= 0xFFFF:
                issues.append(
                    ODValidationIssue("error", index, None, "index_range", "Index must be 16-bit")
                )
                continue
            if index in seen_indices:
                issues.append(
                    ODValidationIssue("error", index, None, "duplicate_index", "Duplicate OD index")
                )
            seen_indices.add(index)

            try:
                entry = object_dictionary[index]
            except (KeyError, TypeError, AttributeError):
                issues.append(
                    ODValidationIssue("error", index, None, "missing_entry", "Index has no entry")
                )
                continue

            issues.extend(self._validate_entry(index, entry))

        return issues

    def validate_or_raise(self, object_dictionary: Any) -> None:
        issues = [
            issue for issue in self.validate(object_dictionary)
            if issue.severity == "error"
        ]
        if issues:
            details = "; ".join(
                f"{issue.code}@{issue.index:04X}"
                if issue.index is not None else issue.code
                for issue in issues
            )
            raise ValueError(details)

    def _indices(self, object_dictionary: Any) -> Iterable[Any]:
        indices = getattr(object_dictionary, "indices", None)
        if callable(indices):
            indices = indices()
        if indices is not None:
            return indices
        if hasattr(object_dictionary, "keys"):
            return object_dictionary.keys()
        if isinstance(object_dictionary, dict):
            return object_dictionary.keys()
        return ()

    def _validate_entry(self, index: int, entry: Any) -> list[ODValidationIssue]:
        issues: list[ODValidationIssue] = []

        if isinstance(entry, dict):
            subentries = entry
        elif hasattr(entry, "subindexes"):
            subindexes = getattr(entry, "subindexes")
            subentries = subindexes if isinstance(subindexes, dict) else {}
        else:
            subentries = {0: entry}

        seen_subindexes: set[int] = set()
        for raw_subindex, subentry in subentries.items():
            try:
                subindex = int(raw_subindex)
            except (TypeError, ValueError):
                issues.append(
                    ODValidationIssue(
                        "error", index, None, "invalid_subindex", "Subindex is not integer"
                    )
                )
                continue
            if not 0 <= subindex <= 0xFF:
                issues.append(
                    ODValidationIssue(
                        "error", index, subindex, "subindex_range", "Subindex must be 8-bit"
                    )
                )
            if subindex in seen_subindexes:
                issues.append(
                    ODValidationIssue(
                        "error", index, subindex, "duplicate_subindex", "Duplicate OD subindex"
                    )
                )
            seen_subindexes.add(subindex)
            issues.extend(self._validate_subentry(index, subindex, subentry))

        if 0x1600 <= index <= 0x17FF or 0x1A00 <= index <= 0x1BFF:
            issues.extend(self._validate_pdo_mapping(index, subentries))

        return issues

    def _validate_subentry(
        self,
        index: int,
        subindex: int,
        subentry: Any,
    ) -> list[ODValidationIssue]:
        issues: list[ODValidationIssue] = []

        access_type = getattr(subentry, "access_type", None)
        if access_type is not None:
            normalized = str(access_type).lower()
            if normalized not in VALID_ACCESS_TYPES:
                issues.append(
                    ODValidationIssue(
                        "error",
                        index,
                        subindex,
                        "invalid_access",
                        f"Invalid OD access type: {access_type}",
                    )
                )

        minimum = getattr(subentry, "min", None)
        maximum = getattr(subentry, "max", None)
        if minimum is not None and maximum is not None:
            try:
                if minimum > maximum:
                    issues.append(
                        ODValidationIssue(
                            "error",
                            index,
                            subindex,
                            "min_greater_than_max",
                            "Minimum value is greater than maximum value",
                        )
                    )
            except TypeError:
                pass

        return issues

    def _validate_pdo_mapping(
        self,
        index: int,
        subentries: Dict[int, Any],
    ) -> list[ODValidationIssue]:
        issues: list[ODValidationIssue] = []
        mapping_kind = "RPDO" if 0x1600 <= index <= 0x17FF else "TPDO"

        for subindex, subentry in subentries.items():
            if subindex == 0:
                continue
            value = getattr(subentry, "default", None)
            if isinstance(value, int) and value != 0:
                mapped_index = (value >> 16) & 0xFFFF
                mapped_subindex = (value >> 8) & 0xFF
                mapped_length = value & 0xFF
                if mapped_length == 0:
                    issues.append(
                        ODValidationIssue(
                            "error",
                            index,
                            subindex,
                            "pdo_mapping_zero_length",
                            f"{mapping_kind} mapping entry has zero mapped length",
                        )
                    )
                if mapped_index in (0x1600, 0x1A00):
                    issues.append(
                        ODValidationIssue(
                            "error",
                            index,
                            subindex,
                            "recursive_pdo_mapping",
                            f"{mapping_kind} mapping recursively references a PDO object",
                        )
                    )
                if mapped_length > 64:
                    issues.append(
                        ODValidationIssue(
                            "error",
                            index,
                            subindex,
                            "pdo_mapping_too_long",
                            f"{mapping_kind} mapping length exceeds 64 bits",
                        )
                    )
        return issues
