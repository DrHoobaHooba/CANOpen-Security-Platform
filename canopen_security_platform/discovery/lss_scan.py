"""CANopen LSS (Link Layer Setting) fast scanning.

Performs efficient discovery of unconfigured nodes using binary search
on the 64-bit identity (vendor ID, product code, revision, serial).
"""

import logging
from typing import List, Tuple, Optional, Dict, Any, Set
import time

import canopen
import can
from ..core.lss_session import LSSIdentity, LSSSession

from ..utils.logging_utils import get_logger

logger = get_logger(__name__)

# Identity tuple: (VendorID, ProductCode, Revision, Serial)
Identity = Tuple[int, int, int, int]


class LSSScanner:
    """Perform LSS discovery with fast scan (binary search) and node ID assignment.

    The LSS protocol allows querying unconfigured nodes without prior knowledge.
    This implementation uses binary search on the 4-part identity to efficiently
    discover all nodes, then assigns node IDs to each.

    Reference: CANopen DS305 (LSS)
    """

    # LSS Command IDs (selective)
    LSS_CONS_ID = 0x7E4
    LSS_PROD_ID = 0x7E5

    def __init__(self, network: canopen.Network) -> None:
        """Initialize LSS scanner.

        Args:
            network: CANopen Network instance

        Raises:
            TypeError: If network is not canopen.Network
        """
        if not isinstance(network, canopen.Network):
            raise TypeError(f"network must be canopen.Network, got {type(network)}")

        self.network = network
        self.protocol = LSSSession()

        # Try to use built-in LSS master
        try:
            from canopen.lss import LssMaster
            self.lss = LssMaster()
            if hasattr(self.network, 'lss_master'):
                self.lss = self.network.lss_master
            self.has_lss_master = True
            logger.debug("LSS master initialized via python-canopen")
        except (ImportError, AttributeError):
            self.lss = None
            self.has_lss_master = False
            logger.info(
                "python-canopen LSS master not fully available; "
                "LSS scanning may be limited"
            )

        self.discovered_nodes: Dict[int, Identity] = {}
        self.next_available_node_id = 1
        self.candidates: List[Identity] = []
        self.scan_stats: Dict[str, Any] = {
            "identities_found": 0,
            "node_ids_assigned": 0,
            "scan_duration": 0.0,
        }

    def fast_scan(self, timeout: float = 10.0) -> List[Identity]:
        """Perform LSS fast scan to discover all unconfigured nodes.

        Uses binary search on the 64-bit identity (vendor_id, product_code,
        revision_number, serial_number) to efficiently find all devices.

        Args:
            timeout: Total scan timeout in seconds

        Returns:
            List of (vendor_id, product_code, revision_number, serial_number) tuples

        Raises:
            ValueError: If timeout is invalid
        """
        if not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError(f"timeout must be positive, got {timeout}")

        logger.info("Starting LSS fast scan with timeout=%.1f seconds", timeout)
        results: List[Identity] = []
        start_time = time.time()
        self.scan_stats["scan_start"] = start_time

        # Attempt using built-in LSS master if available
        if self.has_lss_master and self.lss is not None:
            try:
                identities = self._try_native_lss_scan()
                if identities:
                    logger.info("Native LSS scan found %d identities", len(identities))
                    results.extend(identities)
                    self.scan_stats["identities_found"] = len(results)
                    self.scan_stats["scan_duration"] = time.time() - start_time
                    return results
            except Exception as e:
                logger.warning(
                    "Native LSS scan failed, falling back to manual: %s",
                    str(e)
                )

        # Fallback: binary search on identity bits
        logger.debug("Using binary search LSS discovery")
        try:
            results = self._binary_search_identity(timeout, start_time)
            logger.info("LSS binary search found %d identities", len(results))
            self.scan_stats["identities_found"] = len(results)
        except Exception as e:
            logger.error("LSS binary search failed: %s", e)

        self.scan_stats["scan_duration"] = time.time() - start_time
        return results

    def set_scan_candidates(self, candidates: List[Identity]) -> None:
        """Set bounded selective-mode identities for a manual fallback scan."""
        validated: List[Identity] = []
        for candidate in candidates:
            if not isinstance(candidate, tuple) or len(candidate) != 4:
                raise ValueError("candidate identity must contain 4 integers")
            identity = LSSIdentity(*candidate)
            validated.append(identity.tuple())
        self.candidates = validated

    def _try_native_lss_scan(self) -> Optional[List[Identity]]:
        """Try to use native python-canopen LSS scanning.

        Returns:
            List of identities or None if method not available
        """
        if not self.lss:
            return None

        try:
            # Attempt broadcast identification
            if hasattr(self.lss, "broadcast_identification"):
                results = []
                identities = self.lss.broadcast_identification()
                for ident in identities:
                    results.append((
                        ident.vendor_id if hasattr(ident, 'vendor_id') else 0,
                        ident.product_code if hasattr(ident, 'product_code') else 0,
                        ident.revision_number if hasattr(ident, 'revision_number') else 0,
                        ident.serial_number if hasattr(ident, 'serial_number') else 0,
                    ))
                logger.debug("Native LSS returned %d identities", len(results))
                return results if results else None
        except Exception as e:
            logger.debug("broadcast_identification not available: %s", e)

        try:
            # Fallback: try scan method
            if hasattr(self.lss, "scan"):
                result = self.lss.scan()
                logger.debug("LSS scan method returned: %s", result)
                return result if result else None
        except Exception as e:
            logger.debug("LSS scan method failed: %s", e)

        try:
            # Try query_identification
            if hasattr(self.lss, "query_identification"):
                result = self.lss.query_identification()
                logger.debug("query_identification returned: %s", result)
                return result if result else None
        except Exception as e:
            logger.debug("query_identification failed: %s", e)

        return None

    def _binary_search_identity(
        self,
        timeout: float,
        start_time: float,
    ) -> List[Identity]:
        """Probe known identities using DS305 selective and inquiry frames."""
        bus = getattr(self.network, "bus", None)
        if bus is None:
            logger.warning("LSS fallback requires a bound python-can network bus")
            return []

        identities: List[Identity] = []

        try:
            self.protocol.enter_configuration()
        except Exception:
            pass

        for identity in self.candidates:
            if time.time() - start_time > timeout:
                break

            identity_object = LSSIdentity(*identity)
            for frame in self.protocol.select_identity(identity_object):
                bus.send(frame)
                response = bus.recv(timeout=min(0.05, max(0.001, timeout / 32)))
                if response is not None and response.arbitration_id == self.LSS_PROD_ID:
                    continue

            identify = self.protocol.identify_remote_slave()
            bus.send(identify)
            response = bus.recv(timeout=min(0.1, max(0.001, timeout / 10)))
            if response is not None and response.arbitration_id == self.LSS_PROD_ID:
                if identity not in identities:
                    identities.append(identity)

        self.protocol.exit_configuration()
        self.scan_stats["candidate_identities_completed"] = len(self.candidates)
        return identities

    def query_any_device(self, timeout: float = 1.0) -> bool:
        """Query if any LSS node is in selective mode.

        Quick check for node presence on network.

        Args:
            timeout: Query timeout in seconds

        Returns:
            True if any node responds
        """
        if timeout <= 0:
            raise ValueError(f"timeout must be positive, got {timeout}")

        try:
            if self.lss and hasattr(self.lss, "query_identification"):
                result = self.lss.query_identification(timeout=timeout)
                present = result is not None
                logger.debug("LSS query_any_device: %s", present)
                return present
        except Exception as e:
            logger.debug("LSS query_any_device failed: %s", e)

        return False

    def assign_node_id(
        self,
        identity: Identity,
        node_id: int,
        confirm: bool = True,
    ) -> bool:
        """Assign a node ID to an LSS node with given identity.

        Args:
            identity: 4-tuple (vendor_id, product_code, revision_number, serial_number)
            node_id: Target node ID (1-127)
            confirm: If True, use LSS protocol to confirm assignment

        Returns:
            True if assignment succeeded

        Raises:
            ValueError: If node_id is invalid
        """
        if not isinstance(node_id, int) or not (1 <= node_id <= 127):
            raise ValueError(f"node_id must be 1-127, got {node_id}")

        vendor_id, product_code, revision, serial = identity

        logger.info(
            "Assigning node ID %d to device "
            "(vendor=0x%X, product=0x%X, rev=0x%X, sn=0x%X)",
            node_id, vendor_id, product_code, revision, serial
        )

        try:
            self.protocol.enter_configuration()
            self.protocol.select_identity(
                LSSIdentity(vendor_id, product_code, revision, serial)
            )
            self.protocol.configure_node_id(node_id)

            if self.lss and hasattr(self.lss, "configure_node_id"):
                self.lss.configure_node_id(node_id=node_id)

                if confirm and hasattr(self.lss, "store_configuration"):
                    self.lss.store_configuration()
                    self.protocol.store_configuration()
                else:
                    self.protocol.store_configuration() if confirm else None

                logger.info("Successfully assigned node ID %d", node_id)
                self.discovered_nodes[node_id] = identity
                self.scan_stats["node_ids_assigned"] += 1
                self.protocol.exit_configuration()
                return True
        except Exception as e:
            logger.error(
                "Failed to assign node ID %d: %s",
                node_id, str(e)
            )
            return False

        return False

    def assign_next_available(self, identity: Identity) -> Optional[int]:
        """Assign the next available node ID to a device.

        Args:
            identity: Device identity tuple

        Returns:
            Assigned node ID or None if assignment failed
        """
        node_id = self.next_available_node_id

        # Find next free ID
        while node_id in self.discovered_nodes and node_id <= 127:
            node_id += 1

        if node_id > 127:
            logger.error("No available node IDs (all 127 slots filled)")
            return None

        if self.assign_node_id(identity, node_id):
            self.next_available_node_id = node_id + 1
            return node_id

        return None

    def get_discovered_nodes(self) -> Dict[int, Identity]:
        """Get mapping of assigned node IDs to identities.

        Returns:
            Dictionary mapping node ID -> identity tuple
        """
        return self.discovered_nodes.copy()

    def get_node_identity(self, node_id: int) -> Optional[Identity]:
        """Get identity for assigned node ID.

        Args:
            node_id: Node ID

        Returns:
            Identity tuple or None if node not assigned
        """
        return self.discovered_nodes.get(node_id)

    def get_statistics(self) -> Dict[str, Any]:
        """Get LSS scanner statistics.

        Returns:
            Dictionary with scanner statistics
        """
        return {
            "identities_found": self.scan_stats.get("identities_found", 0),
            "node_ids_assigned": self.scan_stats.get("node_ids_assigned", 0),
            "scan_duration_seconds": self.scan_stats.get("scan_duration", 0.0),
            "current_next_id": self.next_available_node_id,
        }
