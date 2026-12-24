#!/usr/bin/env python3
"""KPI monitor xApp (rewrite of the open-source kpimon / kpm_mon_xapp).

Runs on the O-RAN SC Near-RT RIC (m-release) inside the python_xapp_runner
container. Subscribes to E2SM-KPM Report Style 5 (multiple UEs, Indication
Message Format 3) on the ns-3 mmWave E2 node and reports per-UE:

  L1M.SS-RSRP.UEID     dBm   (derived from DL signal PSD per RE, see scenario)
  L1M.SS-RSRQ.UEID     dB
  L1M.SS-SINR.UEID     dB
  CARR.WBCQI.UEID      0..15 (wideband CQI, MmWaveAmc mapping in ns-3)
  RRU.BandwidthDl.UEID MHz   (mmWave carrier bandwidth)

Output: human-readable table on stdout, plus CSV and JSONL files.
Unlike ric-app-kpimon-go (KPM v2, InfluxDB cell/UE counters), this xApp
speaks KPM v3 and needs no external database.
"""
import argparse
import csv
import json
import os
import signal
import threading
import sys
import time
import urllib.request

from lib.xAppBase import xAppBase

METRICS = [
    "L1M.SS-RSRP.UEID",
    "L1M.SS-RSRQ.UEID",
    "L1M.SS-SINR.UEID",
    "CARR.WBCQI.UEID",
    "RRU.BandwidthDl.UEID",
]
LABELS = {
    "L1M.SS-RSRP.UEID": ("RSRP_dBm", "{:8.2f}"),
    "L1M.SS-RSRQ.UEID": ("RSRQ_dB", "{:8.2f}"),
    "L1M.SS-SINR.UEID": ("SINR_dB", "{:8.2f}"),
    "CARR.WBCQI.UEID": ("CQI", "{:8.0f}"),
    "RRU.BandwidthDl.UEID": ("BW_MHz", "{:8.1f}"),
}


def discover_e2_nodes(submgr_debug_url, timeout_s=120):
    """Poll submgr debug REST until at least one E2 node is connected."""
    url = submgr_debug_url.rstrip("/") + "/ric/v1/get_all_e2nodes"
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            nodes = []
            # Response shape varies by release; accept list or dict forms.
            if isinstance(data, list):
                nodes = data
            elif isinstance(data, dict):
                for key in ("e2nodes", "E2Nodes", "nodes", "inventoryNames"):
                    if isinstance(data.get(key), list):
                        nodes = data[key]
                        break
                else:
                    nodes = list(data.keys())
            names = []
            for n in nodes:
                if isinstance(n, str):
                    names.append(n)
                elif isinstance(n, dict):
                    for key in ("inventoryName", "InventoryName", "name", "meid"):
                        if n.get(key):
                            names.append(n[key])
                            break
            names = [n for n in names if n]
            if names:
                return names
        except Exception as exc:  # submgr not up yet / node not connected yet
            print(f"[kpimon] waiting for E2 node via {url}: {exc}", flush=True)
        time.sleep(2)
    return []


class KpiMonXapp(xAppBase):
    def __init__(self, config, http_server_port, rmr_port, out_dir):
        super().__init__(config, http_server_port, rmr_port)
        self.out_dir = out_dir
        os.makedirs(out_dir, exist_ok=True)
        self.csv_path = os.path.join(out_dir, "kpi-monitor.csv")
        self.jsonl_path = os.path.join(out_dir, "kpi-monitor.jsonl")
        self._csv_file = open(self.csv_path, "a", newline="")
        self._csv = csv.writer(self._csv_file)
        if os.path.getsize(self.csv_path) == 0:
            self._csv.writerow(
                ["wall_time", "e2_node", "subscription_id", "ue_id"]
                + [LABELS[m][0] for m in METRICS]
            )
            self._csv_file.flush()
        self.indication_count = 0
        self.control_after = 0
        self.control_dedicated = 50
        self.control_sent = False
        self.e2_node_id = None
        self.first_ue_id = 1
        self.webui_url = ""

    def webui_post(self, payload):
        if not self.webui_url:
            return
        try:
            req = urllib.request.Request(
                self.webui_url.rstrip("/") + "/api/ingest",
                data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=2).read()
        except Exception:
            pass  # WebUI is optional; never break indications

    def webui_control_loop(self):
        while True:
            try:
                with urllib.request.urlopen(
                        self.webui_url.rstrip("/") + "/api/control/next",
                        timeout=3) as resp:
                    cmd = json.loads(resp.read().decode()).get("command")
                if cmd:
                    dedicated = int(cmd["dedicated_prb"])
                    print(f"[kpimon] WebUI RC control: dedicated={dedicated}",
                          flush=True)
                    self.webui_post({"type": "event", "kind": "control",
                                     "text": f"RIC Control sent: dedicated "
                                             f"PRB {dedicated}%"})
                    self.e2sm_rc.send_control_request_style_2_action_6(
                        self.e2_node_id, self.first_ue_id, 0, 100,
                        dedicated, ack_request=1)
            except Exception:
                pass
            time.sleep(1)

    def my_subscription_callback(self, e2_agent_id, subscription_id,
                                 indication_hdr, indication_msg):
        hdr = self.e2sm_kpm.extract_hdr_info(indication_hdr)
        meas = self.e2sm_kpm.extract_meas_data(indication_msg)
        self.indication_count += 1
        print(f"\n[kpimon] RIC Indication #{self.indication_count} from "
              f"{e2_agent_id} sub={subscription_id} "
              f"collectStartTime={hdr.get('colletStartTime')}", flush=True)
        print("  UE      " + " ".join(f"{LABELS[m][0]:>8}" for m in METRICS),
              flush=True)
        ue_meas = meas.get("ueMeasData", {})
        records = []
        for ue_id in sorted(ue_meas, key=lambda x: int(x)):
            values = {}
            for metric in METRICS:
                raw = ue_meas[ue_id]["measData"].get(metric, [None])
                values[metric] = raw[0] if raw else None
            row = [f"{int(ue_id):<7}"]
            for metric in METRICS:
                v = values[metric]
                row.append(LABELS[metric][1].format(v) if v is not None
                           else "     n/a")
            print("  " + " ".join(row), flush=True)
            record = {
                "wall_time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "e2_node": e2_agent_id,
                "subscription_id": subscription_id,
                "ue_id": int(ue_id),
            }
            for metric in METRICS:
                record[LABELS[metric][0]] = values[metric]
            self._csv.writerow([record["wall_time"], e2_agent_id,
                                subscription_id, int(ue_id)]
                               + [values[m] for m in METRICS])
            self._csv_file.flush()
            with open(self.jsonl_path, "a") as fh:
                fh.write(json.dumps(record) + "\n")
            records.append(record)
        if records:
            self.webui_post({"type": "kpi", "records": records})
        if (self.control_after and not self.control_sent
                and self.indication_count >= self.control_after):
            self.control_sent = True
            print(f"[kpimon] sending E2SM-RC Style2/Action6 slice PRB quota "
                  f"min=0 max=100 dedicated={self.control_dedicated} "
                  f"to {self.e2_node_id} ue={self.first_ue_id}", flush=True)
            self.e2sm_rc.send_control_request_style_2_action_6(
                self.e2_node_id, self.first_ue_id, 0, 100,
                self.control_dedicated, ack_request=1)

    @xAppBase.start_function
    def start(self, e2_node_id, ue_ids, report_period_ms):
        # KPM ActionDefinition-Format5 requires >= 2 UE IDs in the ASN.1.
        if len(ue_ids) < 2:
            ue_ids = ue_ids + [ue_ids[0] + 1000]
        print(f"[kpimon] subscribing node={e2_node_id} ranFunc=2 style=5 "
              f"ues={ue_ids} period={report_period_ms}ms metrics={METRICS}",
              flush=True)
        # Subscription can race E2 setup/RNIB population; retry.
        for attempt in range(30):
            try:
                self.e2sm_kpm.subscribe_report_service_style_5(
                    e2_node_id, report_period_ms, ue_ids, METRICS,
                    report_period_ms, self.my_subscription_callback)
                print("[kpimon] subscription accepted, waiting for "
                      "indications...", flush=True)
                return
            except Exception as exc:
                print(f"[kpimon] subscribe attempt {attempt + 1} failed: "
                      f"{exc}; retrying in 2s", flush=True)
                time.sleep(2)
        print("[kpimon] ERROR: subscription failed after retries",
              file=sys.stderr, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="KPI monitor xApp")
    parser.add_argument("--config", type=str, default="")
    parser.add_argument("--http_server_port", type=int, default=8090)
    parser.add_argument("--rmr_port", type=int, default=4560)
    parser.add_argument("--e2_node_id", type=str, default="",
                        help="E2 node inventory name; empty = auto-discover")
    parser.add_argument("--ran_func_id", type=int, default=2)
    parser.add_argument("--ue_ids", type=str, default="1",
                        help="comma-separated UE ids (gNB-CU-UE-F1AP-ID)")
    parser.add_argument("--report_period_ms", type=int, default=1000)
    parser.add_argument("--out_dir", type=str, default="/opt/xApps/results")
    parser.add_argument("--control_after_indications", type=int, default=0,
                        help="send E2SM-RC PRB quota control after N indications (0=off)")
    parser.add_argument("--control_dedicated_prb", type=int, default=50)
    parser.add_argument("--webui_url", type=str, default="",
                        help="push realtime KPIs to WebUI, e.g. http://host:8089")
    parser.add_argument("--submgr_debug_url", type=str,
                        default="http://10.0.2.13:8080")
    args = parser.parse_args()

    e2_node_id = args.e2_node_id
    if not e2_node_id:
        nodes = discover_e2_nodes(args.submgr_debug_url)
        if not nodes:
            print("[kpimon] ERROR: no E2 node discovered; is ns-3 running "
                  "and E2 setup complete?", file=sys.stderr)
            sys.exit(1)
        e2_node_id = nodes[0]
        print(f"[kpimon] discovered E2 nodes {nodes}, using {e2_node_id}",
              flush=True)

    xapp = KpiMonXapp(args.config, args.http_server_port, args.rmr_port,
                      args.out_dir)
    xapp.e2sm_kpm.set_ran_func_id(args.ran_func_id)
    xapp.control_after = args.control_after_indications
    xapp.control_dedicated = args.control_dedicated_prb
    xapp.e2_node_id = e2_node_id
    xapp.webui_url = args.webui_url
    if args.webui_url:
        xapp.webui_post({"type": "event", "kind": "xapp",
                         "text": f"KPI xApp started, node {e2_node_id}"})
        threading.Thread(target=xapp.webui_control_loop, daemon=True).start()
    signal.signal(signal.SIGQUIT, xapp.signal_handler)
    signal.signal(signal.SIGTERM, xapp.signal_handler)
    signal.signal(signal.SIGINT, xapp.signal_handler)
    ue_ids = [int(x) for x in args.ue_ids.split(",") if x.strip()]
    xapp.first_ue_id = ue_ids[0]
    xapp.start(e2_node_id, ue_ids, args.report_period_ms)
