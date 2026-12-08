"""Ryu OpenFlow 1.3 app for adaptive monitoring experiments."""
import csv
import json
import logging
import os
import resource
import time
from datetime import datetime, timezone
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib import hub
from ryu.ofproto import ofproto_v1_3

LOG = logging.getLogger(__name__)
CONFIG_PATH = "/tmp/adm_config.json"
CAPACITY_BPS = 10000000.0
RULES = (
    (1, 1, "10.0.0.3", 3), (1, 2, "10.0.0.3", 3), (2, 1, "10.0.0.3", 2), (3, 1, "10.0.0.3", 2), (6, 3, "10.0.0.3", 1),
    (6, 1, "10.0.0.1", 3), (3, 2, "10.0.0.1", 1), (2, 2, "10.0.0.1", 1), (1, 3, "10.0.0.1", 1),
    (1, 2, "10.0.0.4", 3), (1, 1, "10.0.0.4", 3), (2, 1, "10.0.0.4", 2), (3, 1, "10.0.0.4", 2), (6, 3, "10.0.0.4", 2),
    (6, 2, "10.0.0.2", 3), (3, 2, "10.0.0.2", 1), (2, 2, "10.0.0.2", 1), (1, 3, "10.0.0.2", 2),
)

class AdaptiveMonitor(app_manager.RyuApp):
    """Install primary-path rules and sample the s2-s3 bottleneck."""
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(AdaptiveMonitor, self).__init__(*args, **kwargs)
        self.datapaths = {}
        self.counters = None
        self.counter_time = None
        self.util = 0.0
        self.run_id = None
        self.state = {}
        hub.spawn(self.poll_loop)

    def add_flow(self, datapath, priority, match, actions):
        parser, ofp = datapath.ofproto_parser, datapath.ofproto
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        datapath.send_msg(parser.OFPFlowMod(datapath=datapath, priority=priority, match=match, instructions=inst))

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features(self, event):
        dp = event.msg.datapath
        self.datapaths[dp.id] = dp
        parser = dp.ofproto_parser
        self.add_flow(dp, 0, parser.OFPMatch(), [])
        for dpid, in_port, dst, out_port in RULES:
            if dpid == dp.id:
                # IPv4 forward rule
                match_ip = parser.OFPMatch(in_port=in_port, eth_type=0x0800, ipv4_dst=dst)
                self.add_flow(dp, 100, match_ip, [parser.OFPActionOutput(out_port)])
                # ARP forward rule (target IP matching)
                match_arp = parser.OFPMatch(in_port=in_port, eth_type=0x0806, arp_tpa=dst)
                self.add_flow(dp, 100, match_arp, [parser.OFPActionOutput(out_port)])
        LOG.info("switch ready dpid=%s", dp.id)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, CONFIG_DISPATCHER])
    def state_change(self, event):
        if event.state == MAIN_DISPATCHER:
            self.datapaths[event.datapath.id] = event.datapath
        else:
            self.datapaths.pop(event.datapath.id, None)

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_reply(self, event):
        if not self.run_id:
            return
        now = time.time()
        cap_mbps = 10.0
        if getattr(self, "config", None):
            try:
                cap_mbps = float(self.config.get("capacity_mbps", 10.0) or 10.0)
            except (TypeError, ValueError):
                cap_mbps = 10.0
        cap_bps = max(1000.0, cap_mbps * 1000000.0)
        for stat in event.msg.body:
            if event.msg.datapath.id == 2 and stat.port_no == 2:
                current = (stat.rx_bytes + stat.tx_bytes)
                if self.counters is not None and now > self.counter_time:
                    delta = max(0, current - self.counters)
                    self.util = min(2.0, delta * 8.0 / (now - self.counter_time) / cap_bps)
                self.counters, self.counter_time = current, now
        self.state["replies"] += 1

    def load_config(self):
        try:
            if not os.path.isfile(CONFIG_PATH):
                return None
            mtime = os.path.getmtime(CONFIG_PATH)
            if getattr(self, "_last_config_mtime", None) == mtime and hasattr(self, "_cached_config"):
                return self._cached_config
            with open(CONFIG_PATH, "r") as stream:
                cfg = json.load(stream)
                self._cached_config = cfg
                self._last_config_mtime = mtime
                return cfg
        except (IOError, ValueError):
            return None

    def begin_run(self, config):
        self.run_id = config["run_id"]
        self.config = config
        strat = config.get("strategy", "fixed_1")
        init_interval = 0.5 if strat == "fixed_0.5" else (1.0 if strat == "fixed_1" else 2.0)
        start_time = float(config.get("start_mono", time.monotonic()))
        self.state = {
            "start": start_time,
            "last_poll": 0.0,
            "last_util": 0.0,
            "ewma": 0.0,
            "interval": init_interval,
            "below": 0,
            "requests": 0,
            "replies": 0,
            "cpu_start": resource.getrusage(resource.RUSAGE_SELF).ru_utime + resource.getrusage(resource.RUSAGE_SELF).ru_stime
        }
        base_dir = os.path.dirname(os.path.abspath(__file__))
        folder = os.path.join(base_dir, "results", self.run_id)
        try:
            os.makedirs(folder, exist_ok=True)
            os.chmod(folder, 0o777)
        except Exception:
            pass
        self.csv_path = os.path.join(folder, "controller_samples.csv")
        try:
            with open(self.csv_path, "w", newline="") as stream:
                csv.writer(stream).writerow(["timestamp_utc","elapsed_sec","strategy","pattern","utilization","poll_interval_sec","stats_requests","stats_replies","cpu_seconds"])
            os.chmod(self.csv_path, 0o666)
        except Exception as exc:
            LOG.error("Cannot open %s for write: %s", self.csv_path, exc)
        self.counters, self.counter_time, self.util = None, None, 0.0
        LOG.info("run started: %s (strategy=%s, interval=%.2f)", self.run_id, strat, init_interval)

    def choose_interval(self, elapsed):
        st, strategy = self.state, self.config.get("strategy", "fixed_1")
        util = self.util
        dt = max(.001, elapsed - st["last_poll"])
        slope = abs(util - st["last_util"]) / dt
        st["ewma"] = .5 * util + .5 * st["ewma"]
        if strategy == "fixed_0.5": value = .5
        elif strategy == "fixed_1": value = 1.0
        elif strategy == "fixed_2": value = 2.0
        elif strategy == "threshold":
            if util >= .60: st["interval"], st["below"] = .5, 0
            elif util < .50:
                st["below"] += 1
                if st["below"] >= 3: st["interval"] = 2.0
            else: st["below"] = 0
            value = st["interval"]
        else:
            score = min(1.0, .5*st["ewma"] + .25*min(1.0,slope) + .25*max(0.0,util-st["last_util"]))
            value = max(.25, min(2.0, 2.0*(1.0-score)))
        st["last_util"] = util
        return value

    def poll_loop(self):
        while True:
            try:
                config = self.load_config()
                status = config.get("status") if config else None
                rid = config.get("run_id") if config else None

                # Only initialize run when status is explicitly 'running' and run_id is valid
                if status == "running" and rid and rid != self.run_id:
                    self.begin_run(config)
                elif status != "running" or not rid:
                    # In warmup or idle standby: do not poll switches
                    self.run_id = None
                    hub.sleep(0.2)
                    continue

                if self.run_id and rid == self.run_id:
                    st = self.state
                    elapsed = time.monotonic() - st["start"]
                    if elapsed - st["last_poll"] >= st["interval"]:
                        for dp in list(self.datapaths.values()):
                            try:
                                dp.send_msg(dp.ofproto_parser.OFPPortStatsRequest(dp, 0, dp.ofproto.OFPP_ANY))
                                st["requests"] += 1
                            except Exception:
                                pass
                        interval = self.choose_interval(elapsed)
                        st["last_poll"], st["interval"] = elapsed, interval
                        cpu = resource.getrusage(resource.RUSAGE_SELF).ru_utime + resource.getrusage(resource.RUSAGE_SELF).ru_stime - st["cpu_start"]
                        try:
                            with open(self.csv_path, "a", newline="") as stream:
                                csv.writer(stream).writerow([datetime.now(timezone.utc).isoformat(), round(elapsed,3), self.config.get("strategy"), self.config.get("pattern"), round(self.util,5), interval, st["requests"], st["replies"], round(cpu,5)])
                        except Exception as exc:
                            LOG.error("Cannot write sample to %s: %s", self.csv_path, exc)
                        cong_thr = float(self.config.get("congestion_threshold", 0.80) or 0.80)
                        if self.util >= cong_thr:
                            LOG.warning("[CONGESTION DETECTED] run=%s t=%.2f util=%.3f (>=%.0f%% bottleneck saturation)", self.run_id, elapsed, self.util, cong_thr * 100.0)
                        else:
                            LOG.info("SAMPLE run=%s t=%.2f util=%.3f interval=%.2f", self.run_id, elapsed, self.util, interval)
                else:
                    hub.sleep(0.5)
                    continue
            except Exception as exc:
                LOG.error("Error in poll_loop: %s", exc)
            hub.sleep(.15)
