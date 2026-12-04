#!/usr/bin/env python3
"""
OpenFlow 1.3 Switch Statistics Collector for Ryu SDN Controller.
Extracts 18 runtime features matching configs/feature_schema_kaggle.json
for live DDoS detection and train/serve skew evaluation.

Python 3.9 compatible.
Pure feature extraction engine separated from Ryu event loop for deterministic testing.
"""

import csv
import json
import logging
import os
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
)
logger = logging.getLogger("RyuStatsCollector")

# ---------------------------------------------------------------------------
# Schema constants — order must match configs/feature_schema_kaggle.json
# ---------------------------------------------------------------------------
KAGGLE_FEATURE_COLUMNS: List[str] = [
    "pktcount",
    "bytecount",
    "dur",
    "dur_nsec",
    "tot_dur",
    "flows",
    "packetins",
    "pktperflow",
    "byteperflow",
    "pktrate",
    "Pairflow",
    "Protocol",
    "port_no",
    "tx_bytes",
    "rx_bytes",
    "tx_kbps",
    "rx_kbps",
    "tot_kbps",
]

METADATA_COLUMNS: List[str] = [
    "timestamp",
    "datapath_id",
    "run_id",
    "label",
    "src_ip",
    "dst_ip",
]
ALL_COLUMNS: List[str] = KAGGLE_FEATURE_COLUMNS + METADATA_COLUMNS

# File from which the current run_id is read each poll cycle.
RUN_ID_FILE: str = "/tmp/sdn_run_id.txt"

# Polling and cache defaults
DEFAULT_POLL_SEC: float = 5.0
DEFAULT_TIMEOUT_CLEANUP_SEC: float = 30.0


# ===========================================================================
# Pure module-level helpers — NO Ryu imports, safe to unit-test anywhere
# ===========================================================================

def _safe_get(match: Any, field: str, default: Any = None) -> Any:
    """Retrieve a field from an OpenFlow match dict or object safely."""
    if callable(getattr(match, "get", None)):
        return match.get(field, default)
    val = getattr(match, field, None)
    if val is not None:
        return val
    try:
        return match[field]
    except (KeyError, TypeError, IndexError):
        return default


def flow_signature_5tuple(match: Any) -> Optional[Tuple[str, str, int, int, int]]:
    """Return 5-tuple signature (ipv4_src, ipv4_dst, src_port, dst_port, ip_proto).

    Returns None explicitly when the flow has no IP fields (e.g. non-IP L2 flows
    or table-miss). This prevents collapsed signatures across non-IP flows.

    Args:
        match: a dict or object exposing .get() / attribute access.

    Returns:
        (src_ip, dst_ip, src_port, dst_port, proto) or None.
    """
    src = _safe_get(match, "ipv4_src")
    dst = _safe_get(match, "ipv4_dst")
    if not src or not dst:
        return None

    proto = int(_safe_get(match, "ip_proto", 0) or 0)
    tp_src = int(_safe_get(match, "tcp_src") or _safe_get(match, "udp_src") or 0)
    tp_dst = int(_safe_get(match, "tcp_dst") or _safe_get(match, "udp_dst") or 0)

    return (str(src), str(dst), tp_src, tp_dst, proto)


def flow_endpoints(match: Any) -> Optional[Tuple[str, str]]:
    """Return (src, dst) as plain strings for a flow's match dict/object.

    Returns None if IP fields are not present. Non-IP flows must not collapse
    into MAC-based endpoints for Pairflow.

    Args:
        match: a dict or object exposing .get() / attribute access.

    Returns:
        (src, dst) tuple of IP strings, or None.
    """
    src = _safe_get(match, "ipv4_src")
    dst = _safe_get(match, "ipv4_dst")
    if not src or not dst:
        return None
    return (str(src), str(dst))


def compute_pairflow(flows: List[Any]) -> List[int]:
    """Return a per-flow list: 1 if a complementary reverse flow exists in the same
    poll on the same switch, 0 otherwise.

    Uses 5-tuple matching: (ipv4_src, ipv4_dst, tp_src, tp_dst, ip_proto).
    If a flow has no IP fields (e.g. non-IP L2 flows or table-miss), Pairflow is
    explicitly 0 to prevent collapsed signatures.

    Args:
        flows: list of flow-stat objects whose .match supports flow_signature_5tuple().

    Returns:
        List[int] aligned with `flows`.
    """
    signatures: List[Optional[Tuple[str, str, int, int, int]]] = [
        flow_signature_5tuple(getattr(f, "match", {})) for f in flows
    ]
    present_signatures = {s for s in signatures if s is not None}

    result: List[int] = []
    for sig in signatures:
        if sig is None:
            result.append(0)
        else:
            src, dst, tp_src, tp_dst, proto = sig
            reverse_sig = (dst, src, tp_dst, tp_src, proto)
            result.append(1 if reverse_sig in present_signatures else 0)
    return result


def read_run_id() -> str:
    """Read the current run identifier from RUN_ID_FILE.

    Called fresh on every poll so that the orchestrator can rotate the run_id
    mid-session by writing a new value to the file.

    Returns:
        The stripped file contents, or "none" if the file is missing or empty.
    """
    try:
        with open(RUN_ID_FILE, "r", encoding="utf-8") as fh:
            val = fh.read().strip()
            return val if val else "none"
    except OSError:
        return "none"


def proto_to_str(ip_proto: Optional[int]) -> str:
    """Map numeric IP protocol number to a standardised protocol string."""
    if ip_proto == 6:
        return "TCP"
    if ip_proto == 17:
        return "UDP"
    if ip_proto == 1:
        return "ICMP"
    return "OTHER"


# ===========================================================================
# Feature-engineering engine (pure Python, no Ryu)
# ===========================================================================

class StatsFeatureEngine:
    """Extract the 18 Kaggle-compatible features from switch statistics.

    Completely independent of Ryu to allow deterministic unit testing and
    offline replay. The Ryu application wrapper delegates all computation here.
    """

    def __init__(
        self,
        output_dir: str = "data/real_mininet",
        poll_sec: float = DEFAULT_POLL_SEC,
    ) -> None:
        self.output_dir: str = output_dir
        self.poll_sec: float = poll_sec

        # PacketIn window counter (reset each poll)
        self.packetin_counter: int = 0

        # Per-flow pktrate cache: flow_key -> (timestamp, packet_count)
        self.prev_flow_stats: Dict[Tuple, Tuple[float, int]] = {}

        # Port stats cache: (dpid, port_no) -> stats dict
        self.port_stats_cache: Dict[Tuple[int, int], Dict[str, Any]] = {}

        # Accounting
        self.total_rows_written: int = 0
        self.total_polls: int = 0

        # Tracking for compatibility
        self._current_run_id: str = "none"

    # -----------------------------------------------------------------------
    # PacketIn counter helpers
    # -----------------------------------------------------------------------

    def increment_packetin(self, count: int = 1) -> None:
        """Increment windowed PacketIn counter (called from PacketIn handler)."""
        self.packetin_counter += count

    def get_and_reset_packetins(self) -> int:
        """Atomically read and reset the windowed PacketIn counter."""
        val = self.packetin_counter
        self.packetin_counter = 0
        return val

    # -----------------------------------------------------------------------
    # Port stats helpers
    # -----------------------------------------------------------------------

    def update_port_stats(
        self,
        dpid: int,
        port_no: int,
        tx_bytes: int,
        rx_bytes: int,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Update port cache and return instantaneous bandwidth rates."""
        if now is None:
            now = time.time()

        key = (dpid, port_no)
        prev = self.port_stats_cache.get(key)

        if prev is not None:
            delta_t = max(0.001, now - prev["timestamp"])
            delta_tx = max(0, tx_bytes - prev["tx_bytes"])
            delta_rx = max(0, rx_bytes - prev["rx_bytes"])
            tx_kbps: int = int((delta_tx * 8) / (delta_t * 1000))
            rx_kbps: float = round((delta_rx * 8) / (delta_t * 1000), 2)
            tot_kbps: float = round(float(tx_kbps) + rx_kbps, 2)
        else:
            tx_kbps, rx_kbps, tot_kbps = 0, 0.0, 0.0

        stats: Dict[str, Any] = {
            "timestamp": now,
            "port_no": port_no,
            "tx_bytes": tx_bytes,
            "rx_bytes": rx_bytes,
            "tx_kbps": tx_kbps,
            "rx_kbps": rx_kbps,
            "tot_kbps": tot_kbps,
        }
        self.port_stats_cache[key] = stats
        return stats

    def has_port_stats(self, dpid: int, port_no: Optional[int] = None) -> bool:
        """Return True if port stats have been received for this dpid (or specific port)."""
        if port_no is not None:
            return (dpid, port_no) in self.port_stats_cache
        return any(k[0] == dpid for k in self.port_stats_cache)

    def get_port_stats(self, dpid: int, port_no: int) -> Optional[Dict[str, Any]]:
        """Return cached port stats or None if not present in cache."""
        return self.port_stats_cache.get((dpid, port_no))

    # -----------------------------------------------------------------------
    # Flow cache eviction
    # -----------------------------------------------------------------------

    def evict_stale_flow_stats(
        self, now: Optional[float] = None, max_age: float = DEFAULT_TIMEOUT_CLEANUP_SEC
    ) -> int:
        """Evict entries from prev_flow_stats not seen for max_age seconds.

        Args:
            now: current epoch timestamp.
            max_age: maximum allowed age in seconds before eviction (default 30s).

        Returns:
            Number of evicted entries.
        """
        if now is None:
            now = time.time()
        stale_keys = [
            k for k, (ts, _) in self.prev_flow_stats.items()
            if (now - ts) > max_age
        ]
        for k in stale_keys:
            del self.prev_flow_stats[k]
        return len(stale_keys)

    # -----------------------------------------------------------------------
    # Main feature extraction
    # -----------------------------------------------------------------------

    def extract_features_from_flows(
        self,
        dpid: int,
        flows: List[Any],
        packetins: int,
        run_id: str,
        now: Optional[float] = None,
        label: int = 0,
    ) -> List[Dict[str, Any]]:
        """Extract one feature row per flow from a FlowStatsReply body.

        Skips priority-0 (table-miss) entries in FlowStats rows and in `flows` count.
        Calculates rates, bidirectional 5-tuple Pairflow presence, and port throughput.
        Handles port-stats race: if port cache has no entry yet for this dpid/port,
        skips the row's kbps computation for that poll instead of writing zeros.

        Args:
            dpid: datapath identifier integer.
            flows: list of flow stat objects (may include table-miss).
            packetins: windowed PacketIn count for this poll.
            run_id: current experiment run identifier string.
            now: epoch timestamp (defaults to time.time()).
            label: ground-truth label (0=benign, 1=attack).

        Returns:
            List of dicts with keys = ALL_COLUMNS.
        """
        if now is None:
            now = time.time()

        # Filter priority-0 (table-miss) entries: they are excluded from rows and flows count
        non_miss_flows = [f for f in flows if getattr(f, "priority", 1) > 0]
        n_flows = len(non_miss_flows)
        pairflow_flags = compute_pairflow(non_miss_flows)
        results: List[Dict[str, Any]] = []

        for flow, pf_flag in zip(non_miss_flows, pairflow_flags):
            match = getattr(flow, "match", {})
            in_port: int = int(_safe_get(match, "in_port", 1))
            ip_proto: Optional[int] = _safe_get(match, "ip_proto")
            tp_src = _safe_get(match, "tcp_src") or _safe_get(match, "udp_src") or 0
            tp_dst = _safe_get(match, "tcp_dst") or _safe_get(match, "udp_dst") or 0

            packet_count: int = int(getattr(flow, "packet_count", 0))
            byte_count: int = int(getattr(flow, "byte_count", 0))
            dur: int = int(getattr(flow, "duration_sec", 0))
            dur_nsec: int = int(getattr(flow, "duration_nsec", 0))
            # Kaggle tot_dur represents flow duration in nanoseconds (dur * 1e9 + dur_nsec)
            tot_dur: float = float(dur * 1_000_000_000 + dur_nsec)

            # Packet rate via delta cache
            flow_key = (
                dpid,
                in_port,
                ip_proto,
                _safe_get(match, "ipv4_src", ""),
                _safe_get(match, "ipv4_dst", ""),
                tp_src,
                tp_dst,
            )
            prev_entry = self.prev_flow_stats.get(flow_key)
            if prev_entry is not None:
                delta_t = max(0.001, now - prev_entry[0])
                delta_pkts = max(0, packet_count - prev_entry[1])
                pktrate: int = int(delta_pkts / delta_t)
            else:
                pktrate = 0
            self.prev_flow_stats[flow_key] = (now, packet_count)

            # Per-switch averages (using non-table-miss flow count)
            pktperflow: int = int(packet_count / max(1, n_flows))
            byteperflow: int = int(byte_count / max(1, n_flows))

            # Port stats and race condition handling
            cached_port = self.get_port_stats(dpid, in_port)
            if cached_port is not None:
                tx_bytes: Any = int(cached_port["tx_bytes"])
                rx_bytes: Any = int(cached_port["rx_bytes"])
                tx_kbps: Any = int(cached_port["tx_kbps"])
                rx_kbps: Any = float(cached_port["rx_kbps"])
                tot_kbps: Any = float(cached_port["tot_kbps"])
            else:
                # Port-stats race: if the port cache for that dpid has no entry yet,
                # skip the row's kbps computation for that poll instead of writing zeros.
                tx_bytes = 0
                rx_bytes = 0
                tx_kbps = ""
                rx_kbps = ""
                tot_kbps = ""

            row: Dict[str, Any] = {
                # --- 18 Kaggle features ---
                "pktcount": packet_count,
                "bytecount": byte_count,
                "dur": dur,
                "dur_nsec": dur_nsec,
                "tot_dur": tot_dur,
                "flows": n_flows,
                "packetins": packetins,
                "pktperflow": pktperflow,
                "byteperflow": byteperflow,
                "pktrate": pktrate,
                "Pairflow": pf_flag,
                "Protocol": proto_to_str(ip_proto),
                "port_no": in_port,
                "tx_bytes": tx_bytes,
                "rx_bytes": rx_bytes,
                "tx_kbps": tx_kbps,
                "rx_kbps": rx_kbps,
                "tot_kbps": tot_kbps,
                # --- Metadata (metadata only, not model input) ---
                "timestamp": now,          # epoch float (time.time())
                "datapath_id": str(dpid),
                "run_id": run_id,
                "label": label,            # Always 0 at collection; ignored in favor of ground-truth manifest
                "src_ip": str(_safe_get(match, "ipv4_src", "") or ""),
                "dst_ip": str(_safe_get(match, "ipv4_dst", "") or ""),
            }
            results.append(row)

        # Evict prev_flow_stats entries not seen for 30s
        self.evict_stale_flow_stats(now=now, max_age=DEFAULT_TIMEOUT_CLEANUP_SEC)

        return results

    # -----------------------------------------------------------------------
    # CSV / manifest I/O
    # -----------------------------------------------------------------------

    def _paths_for(self, run_id: str) -> Tuple[str, str]:
        """Compute (csv_path, manifest_path) for the given run_id.

        Collector writes collector_meta_<run_id>.json to prevent collision
        with the orchestrator's ground-truth manifest_<run_id>.json.
        """
        csv_path = os.path.join(self.output_dir, f"{run_id}.csv")
        manifest_path = os.path.join(self.output_dir, f"collector_meta_{run_id}.json")
        return csv_path, manifest_path

    def write_rows_to_csv(self, rows: List[Dict[str, Any]]) -> None:
        """Append feature rows to the CSV for the current run_id.

        Do not write rows when run_id is 'none'.
        Automatically writes a header on the first write to a new file.
        """
        if not rows:
            return

        run_id = rows[0].get("run_id", "none")
        if run_id == "none":
            # Do not write rows when run_id is 'none'
            return

        csv_path, manifest_path = self._paths_for(run_id)
        os.makedirs(self.output_dir, exist_ok=True)
        file_exists = os.path.exists(csv_path) and os.path.getsize(csv_path) > 0

        with open(csv_path, mode="a", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=ALL_COLUMNS)
            if not file_exists:
                writer.writeheader()
            for row in rows:
                writer.writerow(row)

        self.total_rows_written += len(rows)
        self.total_polls += 1
        self._current_run_id = run_id

        # Derive manifest metadata
        label = rows[0].get("label", 0)
        traffic_type = os.environ.get(
            "TRAFFIC_TYPE", "benign_baseline" if label == 0 else "attack"
        )
        switch_dpid = str(rows[0].get("datapath_id", "1")).zfill(16)

        self._update_manifest(
            run_id=run_id,
            csv_path=csv_path,
            manifest_path=manifest_path,
            traffic_type=traffic_type,
            switch_dpid=switch_dpid,
        )

    def _update_manifest(
        self,
        run_id: str,
        csv_path: str,
        manifest_path: str,
        traffic_type: str = "benign_baseline",
        switch_dpid: str = "0000000000000001",
    ) -> None:
        """Persist run metadata with epoch float timestamp and all spec fields."""
        manifest_data = {
            "run_id": run_id,
            "timestamp": time.time(),          # epoch float — project rule
            "poll_interval_sec": self.poll_sec,
            "total_polls": self.total_polls,
            "total_rows": self.total_rows_written,
            "total_rows_written": self.total_rows_written,
            "traffic_type": traffic_type,
            "switch_dpid": switch_dpid,
            "features_logged": len(KAGGLE_FEATURE_COLUMNS),
            "csv_path": csv_path,
            "feature_columns": KAGGLE_FEATURE_COLUMNS,
            "schema_compliant": True,
        }
        try:
            with open(manifest_path, "w", encoding="utf-8") as fh:
                json.dump(manifest_data, fh, indent=2)
        except Exception as exc:
            logger.error("Failed to write manifest: %s", exc)

    # Compatibility shim — old code referenced these attributes directly
    @property
    def csv_path(self) -> str:
        csv_p, _ = self._paths_for(self._current_run_id)
        return csv_p

    @property
    def manifest_path(self) -> str:
        _, m = self._paths_for(self._current_run_id)
        return m


# ===========================================================================
# Ryu OpenFlow 1.3 controller application
# ===========================================================================

# Provide fallback stubs when Ryu is not installed (Windows dev / CI).
try:
    from ryu.base import app_manager
    from ryu.controller import ofp_event
    from ryu.controller.handler import (
        CONFIG_DISPATCHER,
        MAIN_DISPATCHER,
        set_ev_cls,
    )
    from ryu.lib import hub
    from ryu.lib.packet import ethernet, ipv4, tcp, udp, packet as ryu_packet
    from ryu.ofproto import ofproto_v1_3

    RYU_AVAILABLE: bool = True
except ImportError:
    RYU_AVAILABLE = False

    class _RyuAppStub:  # type: ignore
        class RyuApp:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                pass

    app_manager = _RyuAppStub()  # type: ignore

    def set_ev_cls(*args: Any, **kwargs: Any):  # type: ignore
        def decorator(func):  # type: ignore
            return func
        return decorator

    CONFIG_DISPATCHER = 1
    MAIN_DISPATCHER = 2
    ofproto_v1_3 = None  # type: ignore
    hub = None  # type: ignore
    ofp_event = None  # type: ignore
    ethernet = None  # type: ignore
    ipv4 = None  # type: ignore
    tcp = None  # type: ignore
    udp = None  # type: ignore
    ryu_packet = None  # type: ignore


class StatsCollectorApp(app_manager.RyuApp):  # type: ignore
    """Ryu OpenFlow 1.3 application: polls switches, derives 18 features, writes CSV."""

    OFP_VERSIONS = (
        [ofproto_v1_3.OFP_VERSION] if (RYU_AVAILABLE and ofproto_v1_3) else []
    )

    # Class-level constants
    POLL_SEC: float = float(os.environ.get("POLL_INTERVAL_SEC", DEFAULT_POLL_SEC))
    MATCH_PORTS: bool = True
    MAX_FLOWS_PER_SWITCH: int = 2000

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super(StatsCollectorApp, self).__init__(*args, **kwargs)
        self.name = "StatsCollectorApp"

        self.poll_sec: float = self.POLL_SEC
        self.datapaths: Dict[int, Any] = {}
        self.mac_to_port: Dict[int, Dict[str, int]] = {}

        # Per-switch active flow count (tracked from FlowStats replies)
        self.flow_count_per_switch: Dict[int, int] = {}

        # Per-datapath multipart FlowStats buffer
        self._flow_buf: Dict[int, List[Any]] = {}

        # OpenFlow stats message accounting
        self.stats_requests_sent: int = 0
        self.stats_replies_received: int = 0

        self.engine = StatsFeatureEngine(
            output_dir="data/real_mininet",
            poll_sec=self.poll_sec,
        )
        self.monitor_thread = None

        if RYU_AVAILABLE and hub is not None:
            self.monitor_thread = hub.spawn(self._monitor_loop)
            logger.info(
                "StatsCollectorApp initialised. poll_sec=%s, match_ports=%s, max_flows=%s",
                self.poll_sec, self.MATCH_PORTS, self.MAX_FLOWS_PER_SWITCH,
            )

    # -----------------------------------------------------------------------
    # Switch connection
    # -----------------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER) if RYU_AVAILABLE else (lambda f: f)
    def switch_features_handler(self, ev: Any) -> None:
        """Install table-miss (priority 0) to send unmatched packets to controller."""
        dp = ev.msg.datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        self.datapaths[dp.id] = dp

        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        dp.send_msg(
            parser.OFPFlowMod(datapath=dp, priority=0, match=match, instructions=inst)
        )
        logger.info("Table-miss installed on DPID %s", dp.id)

    # -----------------------------------------------------------------------
    # Polling loop
    # -----------------------------------------------------------------------

    def _before_poll_cycle(self) -> bool:
        """Hook called before each polling cycle; subclasses may pause or adapt interval."""
        return True

    def _monitor_loop(self) -> None:
        """Green-thread loop: request FlowStats + PortStats on each switch."""
        while True:
            should_poll = self._before_poll_cycle()
            if should_poll:
                for dp in list(self.datapaths.values()):
                    self._send_stats_request(dp)
            if hub is not None:
                hub.sleep(self.poll_sec if should_poll else 0.2)

    def _send_stats_request(self, dp: Any) -> None:
        parser = dp.ofproto_parser
        ofp = dp.ofproto
        dp.send_msg(parser.OFPFlowStatsRequest(dp))
        dp.send_msg(parser.OFPPortStatsRequest(dp, 0, ofp.OFPP_ANY))
        self.stats_requests_sent += 2

    # -----------------------------------------------------------------------
    # Port stats reply — update bandwidth cache
    # -----------------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER) if RYU_AVAILABLE else (lambda f: f)
    def port_stats_reply_handler(self, ev: Any) -> None:
        msg = ev.msg
        dpid: int = msg.datapath.id
        now: float = time.time()
        self.stats_replies_received += 1
        for stat in msg.body:
            if stat.port_no > 0xEF00:  # skip internal / special ports
                continue
            self.engine.update_port_stats(
                dpid=dpid,
                port_no=stat.port_no,
                tx_bytes=stat.tx_bytes,
                rx_bytes=stat.rx_bytes,
                now=now,
            )

    # -----------------------------------------------------------------------
    # Flow stats reply — multipart buffering then feature extraction
    # -----------------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER) if RYU_AVAILABLE else (lambda f: f)
    def flow_stats_reply_handler(self, ev: Any) -> None:
        """Buffer multipart FlowStats replies; process once OFPMPF_REPLY_MORE clears."""
        msg = ev.msg
        dp = msg.datapath
        dpid: int = dp.id

        # Accumulate this segment into the per-datapath buffer
        self._flow_buf.setdefault(dpid, []).extend(msg.body)

        # Buffer multipart FlowStats replies until OFPMPF_REPLY_MORE is clear
        if msg.flags & dp.ofproto.OFPMPF_REPLY_MORE:
            return

        # All segments received — pop the buffer and process
        all_stats = self._flow_buf.pop(dpid, [])
        self.stats_replies_received += 1

        # Skip priority-0 (table-miss) entries in FlowStats rows and in `flows` count
        flows = [s for s in all_stats if getattr(s, "priority", 1) > 0]
        for flow in flows[:5]:
            logger.info("DPID %s FlowStats match sample: %r", dpid, flow.match)
        self.flow_count_per_switch[dpid] = len(flows)

        # Read run_id fresh each poll from /tmp/sdn_run_id.txt
        run_id: str = read_run_id()
        if run_id == "none":
            # Do not write rows when run_id is 'none'
            return

        packetins: int = self.engine.get_and_reset_packetins()
        now: float = time.time()

        # Port-stats race logging: if the port cache for that dpid has no entry yet,
        # extract_features_from_flows will skip kbps computation instead of writing zeros.
        if not self.engine.has_port_stats(dpid):
            logger.debug(
                "DPID %s: port cache has no entry yet; kbps computation will be skipped",
                dpid,
            )

        rows = self.engine.extract_features_from_flows(
            dpid=dpid,
            flows=flows,
            packetins=packetins,
            run_id=run_id,
            now=now,
            label=int(os.environ.get("CURRENT_LABEL", 0)),
        )

        if rows:
            self.engine.write_rows_to_csv(rows)
            logger.info(
                "DPID %s: wrote %d rows (run_id=%s, total=%d)",
                dpid, len(rows), run_id, self.engine.total_rows_written,
            )

    # -----------------------------------------------------------------------
    # PacketIn — learning switch with IPv4-aware flow installation
    # -----------------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER) if RYU_AVAILABLE else (lambda f: f)
    def packet_in_handler(self, ev: Any) -> None:
        """Learn MACs, install IPv4-aware flows, increment PacketIn counter."""
        self.engine.increment_packetin(1)
        msg = ev.msg
        dp = msg.datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        in_port: int = (
            msg.match.get("in_port", 1) if callable(getattr(msg.match, "get", None)) else 1
        )
        dpid: int = dp.id
        self.mac_to_port.setdefault(dpid, {})
        eth_src = eth_dst = ip_src = ip_dst = proto = None
        chosen_out_port = None
        flow_installed = False

        try:
            pkt = ryu_packet.Packet(msg.data)
            eth_pkt = pkt.get_protocols(ethernet.ethernet)[0]
            ip_pkt = pkt.get_protocol(ipv4.ipv4) if ipv4 else None
            tcp_pkt = pkt.get_protocol(tcp.tcp) if tcp else None
            udp_pkt = pkt.get_protocol(udp.udp) if udp else None

            eth_src = eth_pkt.src
            eth_dst = eth_pkt.dst
            ip_src = ip_pkt.src if ip_pkt else None
            ip_dst = ip_pkt.dst if ip_pkt else None
            proto = ip_pkt.proto if ip_pkt else None
            src_mac: str = eth_pkt.src
            dst_mac: str = eth_pkt.dst

            # Learn source MAC -> ingress port
            self.mac_to_port[dpid][src_mac] = in_port
            out_port: int = self.mac_to_port[dpid].get(dst_mac, ofp.OFPP_FLOOD)
            chosen_out_port = out_port

            actions = [parser.OFPActionOutput(out_port)]

            # Install flow: Never install for OFPP_FLOOD
            if out_port != ofp.OFPP_FLOOD:
                self._install_flow(
                    dp=dp,
                    in_port=in_port,
                    out_port=out_port,
                    eth_pkt=eth_pkt,
                    ip_pkt=ip_pkt,
                    tcp_pkt=tcp_pkt,
                    udp_pkt=udp_pkt,
                )
                flow_installed = True

            # Forward this buffered packet
            data = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
            dp.send_msg(
                parser.OFPPacketOut(
                    datapath=dp,
                    buffer_id=msg.buffer_id,
                    in_port=in_port,
                    actions=actions,
                    data=data,
                )
            )
        except Exception:
            logger.exception(
                "PacketIn processing failed (dpid=%s, in_port=%s)", dpid, in_port
            )
            # Fallback flood
            actions = [parser.OFPActionOutput(ofp.OFPP_FLOOD)]
            dp.send_msg(
                parser.OFPPacketOut(
                    datapath=dp,
                    buffer_id=msg.buffer_id,
                    in_port=in_port,
                    actions=actions,
                    data=msg.data,
                )
            )
        finally:
            logger.info(
                "PacketIn dpid=%s in_port=%s eth_src=%s eth_dst=%s ip_src=%s ip_dst=%s proto=%s out_port=%s flow_installed=%s",
                dpid, in_port, eth_src, eth_dst, ip_src, ip_dst, proto, chosen_out_port, flow_installed,
            )

    def _install_flow(
        self,
        dp: Any,
        in_port: int,
        out_port: int,
        eth_pkt: Any,
        ip_pkt: Any,
        tcp_pkt: Any = None,
        udp_pkt: Any = None,
    ) -> None:
        """Install a flow for the observed packet direction.

        1. In packet_in_handler, install IPv4 flows with eth_type=0x0800, ipv4_src,
           ipv4_dst, ip_proto, and tcp/udp ports when MATCH_PORTS is True (default True).
           L2 match for non-IP.
           Never install for OFPP_FLOOD.
           idle_timeout = max(20, 3*POLL_SEC).
           Above MAX_FLOWS_PER_SWITCH (default 2000), fall back to IP-only matches.
        """
        parser = dp.ofproto_parser
        ofp = dp.ofproto

        # Never install for OFPP_FLOOD
        if out_port == ofp.OFPP_FLOOD:
            return

        current_flows = self.flow_count_per_switch.get(dp.id, 0)
        should_match_ports = self.MATCH_PORTS and (current_flows <= self.MAX_FLOWS_PER_SWITCH)

        if ip_pkt is not None:
            # IPv4 flow match
            match_kwargs: Dict[str, Any] = {
                "in_port": in_port,
                "eth_type": 0x0800,
                "ipv4_src": ip_pkt.src,
                "ipv4_dst": ip_pkt.dst,
                "ip_proto": ip_pkt.proto,
            }
            if should_match_ports:
                if tcp_pkt is not None:
                    match_kwargs["tcp_src"] = tcp_pkt.src_port
                    match_kwargs["tcp_dst"] = tcp_pkt.dst_port
                elif udp_pkt is not None:
                    match_kwargs["udp_src"] = udp_pkt.src_port
                    match_kwargs["udp_dst"] = udp_pkt.dst_port
            match = parser.OFPMatch(**match_kwargs)
        else:
            # Non-IP: L2 match
            match = parser.OFPMatch(
                in_port=in_port,
                eth_type=eth_pkt.ethertype,
                eth_src=eth_pkt.src,
                eth_dst=eth_pkt.dst,
            )

        # idle_timeout 20 is fine only if POLL_SEC <= 6; set idle_timeout = max(20, 3*POLL_SEC)
        idle_timeout: int = max(20, int(3 * self.poll_sec))
        inst = [
            parser.OFPInstructionActions(
                ofp.OFPIT_APPLY_ACTIONS, [parser.OFPActionOutput(out_port)]
            )
        ]
        dp.send_msg(
            parser.OFPFlowMod(
                datapath=dp,
                priority=10,        # above table-miss (0), below mitigation rules
                match=match,
                instructions=inst,
                idle_timeout=idle_timeout,
                hard_timeout=0,     # let idle_timeout evict
            )
        )


# ===========================================================================
# Self-test entry point (no Ryu required)
# ===========================================================================

def _selftest() -> None:
    """Feed fake flow-stat objects through all pure functions and write a CSV.

    Exercises the full row-building path without needing a live Ryu instance.
    Run with:   python controller/ryu_apps/stats_collector.py --selftest
    """
    import tempfile
    from types import SimpleNamespace as NS

    print("=== stats_collector self-test ===")

    # --- 1. flow_endpoints & flow_signature_5tuple ---
    fwd_match = {
        "in_port": 1,
        "eth_type": 0x0800,
        "ipv4_src": "10.0.0.1",
        "ipv4_dst": "10.0.0.100",
        "ip_proto": 6,
        "tcp_src": 5000,
        "tcp_dst": 80,
    }
    rev_match = {
        "in_port": 2,
        "eth_type": 0x0800,
        "ipv4_src": "10.0.0.100",
        "ipv4_dst": "10.0.0.1",
        "ip_proto": 6,
        "tcp_src": 80,
        "tcp_dst": 5000,
    }
    assert flow_endpoints(fwd_match) == ("10.0.0.1", "10.0.0.100"), "flow_endpoints IPv4 failed"
    assert flow_endpoints({"eth_src": "aa:bb", "eth_dst": "cc:dd"}) is None, "Non-IP must return None (no collapsed sigs)"
    assert flow_endpoints({}) is None, "flow_endpoints empty failed"
    print("  [OK] flow_endpoints")

    # --- 2. compute_pairflow (5-tuple and non-IP zeroing) ---
    def fl_5t(s: str, d: str, sp: int, dp: int, proto: int = 6) -> NS:
        return NS(
            priority=10,
            match={
                "in_port": 1,
                "eth_type": 0x0800,
                "ipv4_src": s,
                "ipv4_dst": d,
                "ip_proto": proto,
                "tcp_src": sp,
                "tcp_dst": dp,
            },
        )

    pair_result = compute_pairflow([
        fl_5t("10.0.0.1", "10.0.0.2", 5000, 80),
        fl_5t("10.0.0.2", "10.0.0.1", 80, 5000),
    ])
    assert pair_result == [1, 1], f"compute_pairflow 5-tuple symmetric failed: {pair_result}"

    # Non-IP flows must get Pairflow = 0 explicitly
    mac_result = compute_pairflow([
        NS(priority=10, match={"in_port": 1, "eth_src": "a", "eth_dst": "b"}),
        NS(priority=10, match={"in_port": 2, "eth_src": "b", "eth_dst": "a"}),
    ])
    assert mac_result == [0, 0], f"compute_pairflow non-IP must be [0, 0], got: {mac_result}"
    print("  [OK] compute_pairflow (5-tuple symmetric and non-IP zeroing)")

    # --- 3. read_run_id ---
    val = read_run_id()
    assert isinstance(val, str) and len(val) > 0, "read_run_id returned empty"
    print(f"  [OK] read_run_id -> {val!r}")

    # --- 4. Full extract_features_from_flows -> CSV ---
    tmpdir = tempfile.mkdtemp()
    engine = StatsFeatureEngine(output_dir=tmpdir, poll_sec=5.0)

    # Prime port stats cache
    engine.update_port_stats(dpid=1, port_no=1, tx_bytes=10000, rx_bytes=20000, now=1000.0)
    engine.update_port_stats(dpid=1, port_no=1, tx_bytes=60000, rx_bytes=120000, now=1005.0)

    fake_flows = [
        NS(
            priority=10,
            packet_count=500,
            byte_count=50000,
            duration_sec=10,
            duration_nsec=0,
            match=fwd_match.copy(),
        ),
        NS(
            priority=10,
            packet_count=480,
            byte_count=48000,
            duration_sec=10,
            duration_nsec=0,
            match=rev_match.copy(),
        ),
        # Table-miss entry (priority 0) — must be skipped
        NS(
            priority=0,
            packet_count=99,
            byte_count=9900,
            duration_sec=100,
            duration_nsec=0,
            match={},
        ),
    ]

    rows = engine.extract_features_from_flows(
        dpid=1,
        flows=fake_flows,
        packetins=7,
        run_id="selftest_run",
        now=1005.0,
        label=0,
    )

    # Priority-0 table-miss should be skipped
    assert len(rows) == 2, f"Expected 2 rows (table-miss excluded), got {len(rows)}"
    assert rows[0]["flows"] == 2, f"flows count should exclude table-miss, got {rows[0]['flows']}"
    assert rows[0]["Pairflow"] == 1, "Pairflow should be 1 for forward flow"
    assert rows[1]["Pairflow"] == 1, "Pairflow should be 1 for reverse flow"
    # Verify metadata columns presence and values
    assert rows[0]["src_ip"] == "10.0.0.1", f"Expected src_ip '10.0.0.1', got {rows[0]['src_ip']}"
    assert rows[0]["dst_ip"] == "10.0.0.100", f"Expected dst_ip '10.0.0.100', got {rows[0]['dst_ip']}"
    for col in METADATA_COLUMNS:
        assert col in rows[0], f"Missing metadata column: {col}"
    print("  [OK] extract_features_from_flows (table-miss skip, Pairflow, columns, timestamp, src_ip/dst_ip)")

    # Do not write rows when run_id is 'none'
    rows_none = [dict(rows[0], run_id="none")]
    engine.write_rows_to_csv(rows_none)
    none_csv = os.path.join(tmpdir, "none.csv")
    assert not os.path.exists(none_csv), "Rows with run_id='none' must not be written to CSV"
    print("  [OK] run_id='none' guard")

    # Write real rows
    engine.write_rows_to_csv(rows)
    import csv as csv_mod
    csv_path = os.path.join(tmpdir, "selftest_run.csv")
    with open(csv_path, newline="", encoding="utf-8") as fh:
        reader = csv_mod.DictReader(fh)
        written = list(reader)
    assert len(written) == 2, f"Expected 2 CSV rows, got {len(written)}"
    print("  [OK] write_rows_to_csv (2 rows)")

    # Verify collector metadata manifest fields (collector_meta_<run_id>.json)
    manifest_path = os.path.join(tmpdir, "collector_meta_selftest_run.json")
    with open(manifest_path, encoding="utf-8") as fh:
        mf = json.load(fh)
    assert isinstance(mf["timestamp"], float), "Manifest timestamp must be a float (epoch seconds)"
    assert "poll_interval_sec" in mf, "Missing poll_interval_sec in manifest"
    assert "total_rows" in mf, "Missing total_rows in manifest"
    assert "traffic_type" in mf, "Missing traffic_type in manifest"
    assert "switch_dpid" in mf, "Missing switch_dpid in manifest"
    assert "features_logged" in mf and mf["features_logged"] == 18, "features_logged must be 18"
    print("  [OK] manifest schema compliance (collector_meta_<run_id>.json, 5 spec fields + epoch float)")

    # Eviction test
    engine.prev_flow_stats[("fake",)] = (1000.0, 10)
    evicted = engine.evict_stale_flow_stats(now=1040.0, max_age=30.0)
    assert evicted >= 1, "Expected stale flow stat eviction"
    print("  [OK] evict_stale_flow_stats")

    import shutil
    shutil.rmtree(tmpdir, ignore_errors=True)
    print("=== All self-tests passed ===")


# ===========================================================================
# Module entry point
# ===========================================================================

if __name__ == "__main__":
    if "--selftest" in sys.argv:
        _selftest()
    else:
        logger.info(
            "Run with ryu-manager: ryu-manager controller/ryu_apps/stats_collector.py"
        )
