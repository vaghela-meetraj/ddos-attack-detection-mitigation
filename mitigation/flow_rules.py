"""
OpenFlow 1.3 Mitigation Module for DDoS Defense.
Pushes line-rate DROP flow-mods to switches when attack flows are detected.
Python 3.9 compatible.
"""

import logging
import time
from typing import Any, Dict, List, Optional, Set

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [Mitigation] %(message)s"
)
logger = logging.getLogger("Mitigation")

# Global tracking of active blocks
# Format: {src_ip: {"dpid": int, "blocked_at": float, "idle_timeout": int}}
_ACTIVE_BLOCKS: Dict[str, Dict[str, Any]] = {}

# Infrastructure IPs that should never be blocked by drop rules
PROTECTED_IPS: Set[str] = {
    "10.0.0.100",  # Edge Gateway / Victim Server
    "127.0.0.1",
    "0.0.0.0",
}


def install_drop_rule(
    datapath: Any,
    src_ip: str,
    priority: int = 65535,
    idle_timeout: int = 60,
    hard_timeout: int = 120,
    table_id: int = 0
) -> bool:
    """
    Install an OpenFlow 1.3 DROP flow-mod on the switch for a given attacker IP.

    Args:
        datapath: Ryu OpenFlow Datapath object (or mock object).
        src_ip: Malicious IPv4 source address to block.
        priority: Priority of the drop rule (default 65535 = highest).
        idle_timeout: Seconds before rule expires if idle (default 60s).
        hard_timeout: Seconds before rule expires regardless (default 120s).
        table_id: Flow table ID (default 0).

    Returns:
        True if successfully sent, False otherwise.
    """
    if not src_ip or not isinstance(src_ip, str):
        logger.warning("Invalid source IP for drop rule: %r", src_ip)
        return False

    if src_ip in PROTECTED_IPS:
        logger.warning("Attempted to install DROP rule for protected infrastructure IP %s; ignored.", src_ip)
        return False

    dpid = getattr(datapath, "id", 1)

    # Check if already blocked recently to avoid flooding OpenFlow control channel
    now = time.time()
    existing = _ACTIVE_BLOCKS.get(src_ip)
    if existing and (now - existing["blocked_at"]) < 5.0 and existing.get("dpid") == dpid:
        logger.debug("IP %s already blocked on switch %s recently", src_ip, dpid)
        return True

    try:
        ofproto = getattr(datapath, "ofproto", None)
        parser = getattr(datapath, "ofproto_parser", None)

        if ofproto is not None and parser is not None:
            # OpenFlow 1.3: match IPv4 eth_type=0x0800 with ipv4_src
            match = parser.OFPMatch(eth_type=0x0800, ipv4_src=src_ip)
            # Empty actions list drops the packet
            instructions: List[Any] = [
                parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, [])
            ]
            mod = parser.OFPFlowMod(
                datapath=datapath,
                priority=priority,
                match=match,
                instructions=instructions,
                idle_timeout=idle_timeout,
                hard_timeout=hard_timeout,
                table_id=table_id,
                command=ofproto.OFPFC_ADD
            )
            datapath.send_msg(mod)
        else:
            # Standalone / mock datapath execution for unit testing
            if hasattr(datapath, "send_msg"):
                datapath.send_msg({"action": "drop", "src_ip": src_ip, "priority": priority})

        _ACTIVE_BLOCKS[src_ip] = {
            "dpid": dpid,
            "blocked_at": now,
            "idle_timeout": idle_timeout,
            "hard_timeout": hard_timeout
        }

        logger.info(
            "[FLOWMOD] Installed DROP rule for attacker IP %s on Switch %s (Priority=%d, Timeout=%ds)",
            src_ip, dpid, priority, idle_timeout
        )
        return True

    except Exception as exc:
        logger.error("Failed to install drop rule for %s on switch %s: %s", src_ip, dpid, exc)
        return False


def remove_drop_rule(datapath: Any, src_ip: str, table_id: int = 0) -> bool:
    """Remove a previously installed drop rule for an IP."""
    dpid = getattr(datapath, "id", 1)
    try:
        ofproto = getattr(datapath, "ofproto", None)
        parser = getattr(datapath, "ofproto_parser", None)

        if ofproto is not None and parser is not None:
            match = parser.OFPMatch(eth_type=0x0800, ipv4_src=src_ip)
            mod = parser.OFPFlowMod(
                datapath=datapath,
                command=ofproto.OFPFC_DELETE,
                match=match,
                out_port=ofproto.OFPP_ANY,
                out_group=ofproto.OFPG_ANY,
                table_id=table_id
            )
            datapath.send_msg(mod)

        if src_ip in _ACTIVE_BLOCKS:
            del _ACTIVE_BLOCKS[src_ip]

        logger.info("[UNBLOCKED] Removed drop rule for %s on Switch %s", src_ip, dpid)
        return True
    except Exception as exc:
        logger.error("Failed to remove drop rule for %s on switch %s: %s", src_ip, dpid, exc)
        return False


def get_active_blocks() -> Dict[str, Dict[str, Any]]:
    """Return dictionary of currently tracked blocked IPs."""
    # Clean expired blocks from memory
    now = time.time()
    expired = [
        ip for ip, data in _ACTIVE_BLOCKS.items()
        if (now - data["blocked_at"]) > data.get("hard_timeout", 120)
    ]
    for ip in expired:
        del _ACTIVE_BLOCKS[ip]
    return dict(_ACTIVE_BLOCKS)


def is_ip_blocked(src_ip: str) -> bool:
    """Check if an IP address is currently blocked."""
    return src_ip in get_active_blocks()


def clear_all_blocks() -> None:
    """Reset the blocked IP tracker."""
    _ACTIVE_BLOCKS.clear()

