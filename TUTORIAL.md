# Step-by-step: deploy ns3-oran-m-release

O-RAN SC **m-release** Near-RT RIC + **ns3-mmWave v8.0** (ns-3.42) with a
KPI monitor xApp reporting per-UE RSRP / RSRQ / SINR / CQI / bandwidth
over **O-RAN.WG3.E2AP/E2SM/E2SM-KPM/E2SM-RC-R003-v03.00** (KPM Report Style 5, RC Control Style 2/Action 6). Verified end-to-end on
Ubuntu 22.04 (6 cores / 22 GB) on 2026-12-24, including Scenario Zero
(1 LTE eNB + 4 mmWave gNBs, 12 moving UEs) with Wireshark E2AP capture.

## 0. What you are deploying

![Architecture](docs/architecture.svg)

This is a minimal RIC subset (no appmgr/A1/O1/VESPA), not a full
Kubernetes m-release deployment.

Hardware: minimum 4 cores / 8 GB RAM / 40 GB SSD; comfortable
8 cores / 16 GB / 80-100 GB NVMe. Ubuntu 22.04/24.04 x86_64,
kernel SCTP, rootful Docker.

## 1. Install prerequisites (once)

```bash
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2 git g++ cmake make \
  python3 libsctp-dev libboost-all-dev libeigen3-dev tshark curl unzip
sudo usermod -aG docker $USER
sudo usermod -aG wireshark $USER   # packet capture without sudo
```

Answer **Yes** to "Should non-superusers be able to capture packets?"
Log out and back in so the `docker`/`wireshark` groups apply.
Check: `docker info` works without sudo, and kernel SCTP opens:

```bash
python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_SCTP); print('SCTP OK')"
```

If that fails: `sudo modprobe sctp`, or install
`linux-modules-extra-$(uname -r)`.

## 2. Clone

```bash
git clone https://github.com/ethanlin355/ns3-oran-m-release.git
cd ns3-oran-m-release
```

## 3. Preflight (read-only)

```bash
./preflight-ubuntu.sh
```

Checks cores/RAM/disk, kernel SCTP, Docker + compose plugin, build
tools, libsctp headers, and that ports 3800/8080/8088 are free.
Fix any `FAIL` line before continuing.

## 4. Build everything

```bash
./setup-ubuntu.sh            # add --install-deps to apt-install build deps
```

This, idempotently:

1. Clones ns3-mmWave **v8.0** into `ns3-mmwave/`, copies the overlay
   (`ns3-mmwave-overlay/`: scenario + `contrib/oran-interface`), and
   adds the missing `#include <map>` to upstream LTE/mmWave headers.
2. Builds `e2node/libe2node.a`, configures ns-3 optimized, and builds
   `ns3-mmwave/build/scratch/ns3.42-kpi-monitor-scenario-optimized`.
3. Builds the local RIC images (`rtmgr_sim`, `python_xapp_runner` from
   m-release) and pulls e2term/e2mgr/submgr/dbaas from O-RAN SC nexus.

Expect ~5-15 minutes depending on cores. Success ends with
`SETUP DONE. Run: ./run-e2e-ubuntu.sh`.

## 5. Run: 1 static UE

```bash
./run-e2e-ubuntu.sh
```

What happens, in order:

1. RIC starts on the Docker bridge (dbaas first, then the rest).
2. The scenario connects over kernel SCTP to e2term `10.0.2.10:36421`
   and sends **E2 Setup**; wait for `E2SetupResponse received` and
   `["gnb_001_001_0000019b"]` from submgr discovery.
3. The KPI monitor xApp starts in its container and subscribes
   (KPM Report Style 5, UEs `[1, 1001]`; Style 5 needs >=2 UE IDs,
   the dummy is never reported).
4. One **RIC Indication** per sim second; xApp prints:

   ```
   [kpimon] RIC Indication #1 from gnb_001_001_0000019b sub=1 ...
     UE      RSRP_dBm  RSRQ_dB  SINR_dB      CQI   BW_MHz
     1         -75.25   -10.79    45.97       15    100.1
   ```

5. Results land in `results/kpi-monitor.csv` (xApp) and
   `results/kpi-scenario.csv` (simulator-local). RIC stays running.

Stop the RIC: `(cd ric && docker compose down)`.

## 6. Run Scenario Zero: 4 gNBs, 12 moving UEs, E2AP capture

```bash
./run-scenario-zero.sh
```

Same flow, plus: `--numGnbs=4 --numUes=12 --movingUes=true
--simTime=20`, xApp subscribed to UEs 1-12, and an E2AP capture at
`pcap/scenario-zero-e2ap.pcap` (tcpdump in a host-network container;
see Troubleshooting if you prefer native tshark). Expect 19
indications, 228 KPI rows, `results/scenario-zero-kpi.csv` and
`results/scenario-zero-xapp.csv`. Verified ranges: RSRP
-97.7..-62.6 dBm, SINR 23.5..58.7 dB, CQI 14-15, BW 100.08 MHz.

## 7. Verify with Wireshark

```bash
tshark -r pcap/scenario-zero-e2ap.pcap -Y e2ap \
  -T fields -e frame.number -e e2ap.procedureCode -e _ws.col.Info
```

Expected: procedureCode `1` E2setupRequest, `1` E2setupResponse,
`8` RICsubscriptionRequest, `8` RICsubscriptionResponse, then `5`
RICindication once per report. Live capture instead:
`tshark -i any -Y e2ap` (native SCTP, no decode-as needed).

Known cosmetic issue: tshark 4.2.2 prints a dissector assertion
(`epan/asn1.c:232`) on indications with short REAL values. The
encoding is valid; the xApp decodes it.

## 8. Plot the results

```bash
sudo apt-get install -y python3-matplotlib   # once
python3 plot_scenario_zero.py
```

Writes `results/scenario-zero-kpi.png`: RSRP/RSRQ/SINR/CQI/MCS per UE
over sim time, plus UE tracks with gNB/LTE positions.

Example result (Scenario Zero run on Ubuntu, 2026-12-24; 19 reports,
12 UEs, RSRP -97.7..-62.6 dBm, SINR 23.5..58.7 dB, CQI 14-15):

![Scenario Zero example results](docs/scenario-zero-kpi.svg)

## 9. Knobs

Scenario flags (pass to the binary, or edit the run scripts):
`--numGnbs`, `--numUes`, `--ueDistance`, `--movingUes`, `--simTime`,
`--reportPeriod`, `--gnbSpacing`, `--ricIp`, `--csvFile`.
xApp flags: `--ue_ids 1,2,3`, `--report_period_ms`, `--ran_func_id`.

KPI definitions: RSRP/RSRQ are derived from mmWave DL PHY PSD
(mmWave PHY has no native RS measurement); SINR from the PHY SINR
chunk processor; CQI via `MmWaveAmc` wideband mapping; bandwidth is
the configured carrier (139 RB x 12 x 60 kHz = 100.08 MHz), not
allocated PRBs. High SINR / CQI 15 / RSRQ ~-10.79 dB is the
noise-limited LOS model, not a bug.

## 10. Onboarding an xApp

### How onboarding works in this stack

A full OSC Near-RT RIC onboards xApps through **appmgr** (Helm chart
+ xApp descriptor, then routing rules are pushed by rtmgr). This
minimal Compose subset deliberately has **no appmgr and no real
rtmgr**, so onboarding here is the three things appmgr/rtmgr would
normally arrange for you, done statically:

1. **Identity / endpoint**: the xApp runs in the
   `python_xapp_runner` container at bridge IP `10.0.2.20`, RMR port
   `4560`, HTTP callback port `8090`. `lib/xAppBase.py` reads
   `XAPP_IP` and `SUB_MGR_URI` from the environment (defaults
   `10.0.2.20` and `http://10.0.2.13:8088/ric/v1`).
2. **Routing**: `ric/ric/configs/routes.rtg` is the static seed route
   table every service loads at startup. It already routes
   RIC_INDICATION (RMR mtype 12050) and RIC_CONTROL_ACK/FAILURE
   (12041/12042) to the xApp endpoint. A new xApp on a different
   IP/port needs its own route lines here, then a restart of the
   services that must send to it (e2term, submgr).
3. **Subscription**: the xApp POSTs a subscription to submgr's REST
   API (`SUB_MGR_URI` + `/subscriptions`) naming the E2 node `meid`
   (e.g. `gnb_001_001_0000019b`), RAN function ID, report style and
   measurements. Submgr answers asynchronously on the xApp's HTTP
   callback (`:8090/ric/v1/subscriptions/response`) with the
   SubscriptionId -> E2EventInstanceId mapping; indications then
   arrive over RMR mtype 12050 and are matched by that ID.

There is no registration handshake to fail: if routing, endpoint and
subscription are right, indications flow. That is also the debugging
checklist below.

### Onboard the KPI monitor xApp (already in the repo)

Nothing to install: `ric/xApps/python/kpimon_xapp.py` is mounted into
the runner container. The run scripts start it for you. Manually:

```bash
cd ric
docker compose exec -T python_xapp_runner   python3 /opt/xApps/kpimon_xapp.py --rmr_port 4560 \
    --ue_ids 1,2,3 \
    --submgr_debug_url http://10.0.2.13:8080 \
    --out_dir /opt/xApps/results
```

Order matters: start the E2 node (scenario) first and wait for E2
Setup, then start the xApp. Subscribing against a stale RNIB node
succeeds but yields zero indications.

### Onboard your own xApp

1. Copy `ric/xApps/python/kpimon_xapp.py` (or `simple_mon_xapp.py`)
   as a starting point. Subclass `xAppBase`, implement the indication
   callback, and build your subscription with the packers in
   `ric/xApps/python/lib/` (`e2sm_kpm_module.py` for KPM styles
   1-5, RC/CCC modules for control).
2. Pick RAN function ID and report style that the E2 node actually
   advertised in E2 Setup (here: function 2, KPM Style 5; check with
   `curl http://127.0.0.1:3800/v1/nodeb/gnb_001_001_0000019b`).
   Style 5 needs >=2 UE IDs in the subscription.
3. Run it in the runner container (same endpoint/routing as above),
   or give it its own container/IP/port and add matching lines to
   `ric/ric/configs/routes.rtg`, then restart e2term/submgr so they
   pick up the new routes.
4. Verify onboarding in order:
   - xApp log: subscription accepted + SubscriptionId mapping.
   - `curl http://127.0.0.1:8080/ric/v1/get_all_e2nodes` lists your node.
   - Indications arrive (log lines / your callback fires).
   - Wireshark: RICsubscriptionRequest/Response then RICindication
     (section 7).

### Moving to a full RIC later

On a full Kubernetes m-release RIC, replace the static steps with
real onboarding: package the xApp as a Helm chart with an xApp
descriptor (name, version, RMR ports, subscription/control
capabilities), onboard via appmgr's onboarding API, deploy, and let
rtmgr distribute routes. The xApp code and subscription payloads in
this repo carry over; only identity, routing and deployment change.

## 11. E2SM-RC control (R003 v03.00)

The E2 node advertises a second RAN function: E2SM-RC (ID 3, OID
`1.3.6.1.4.1.53148.1.1.2.3`), Control Style 2 (Radio Resource
Allocation Control), Action 6 (Slice-level PRB quota), header /
message / outcome Format 1. Send it from the KPI xApp after N
indications:

```bash
XAPP_EXTRA_ARGS='--control_after_indications 3 --control_dedicated_prb 0' ./run-e2e.sh
# Ubuntu: add --control_after_indications 3 --control_dedicated_prb 0 to the xApp command
```

Flow: xApp RMR 12040 -> e2term -> RICcontrolRequest (procedureCode
4, IEs 29,5,22,23,21) -> E2 node applies -> RICcontrolAcknowledge
(IEs 29,5,32, ControlOutcome Format1 with applied ratios) -> xApp
prints `Received RIC_CONTROL_ACK`. The scenario has no slicing
scheduler, so dedicated PRB ratio maps to gNB DL TxPower
(100 = 30 dBm default, 0 = 10 dBm): watch RSRP/SINR drop in the
next KPM indications (~20 dB at dedicated=0, verified 2026-12-24).
Invalid RAN function/style/action/ratios get RICcontrolFailure
(IEs 29,5,1 + Cause) and `Received RIC_CONTROL_FAILURE` in the xApp.
Wireshark: `tshark -Y 'e2ap.procedureCode==4'` shows request + ack.


## Troubleshooting

- **E2 Setup connects but never registers**: the setup request must
  carry TransactionID (IE 49) and E2nodeComponentConfigAddition
  (IE 50); m-release e2mgr silently rejects without IE 50. This
  repo's e2node already sends both.
- **Re-run setup rejected / TimeToWait**: e2mgr rejects re-setup for
  10 s after a RAN disconnects. The run scripts sleep 12 s; don't
  shorten it.
- **xApp `Address already in use` (8090)**: a previous xApp still
  runs in the runner container. `(cd ric && docker compose restart
  python_xapp_runner)`.
- **Subscription accepted, zero indications**: stale node in RNIB.
  Start the scenario first, wait for E2 Setup, then start the xApp
  (the run scripts already sequence this).
- **`dumpcap: Permission denied`**: add yourself to the `wireshark`
  group (step 1) and re-login, or use the container capture in
  `run-scenario-zero.sh`.
- **Ports 3800/8080/8088 busy**: another RIC/stack is running;
  `docker compose down` it or free the ports (preflight checks).
- **No kernel SCTP / no Docker bridge** (e.g. restricted VM): use
  the VM variant instead — `ric/docker-compose.hostnet.yml` +
  `ric/docker-compose.shim.yml` + `run-e2e.sh`, which runs SCTP over
  a usrsctp UDP-encapsulation shim. See `README.md` Limitations.

## 12. WebUI (liquid glass, realtime)

```bash
./run-webui.sh            # http://<host>:8089/
```

Then start the KPI xApp with `--webui_url http://<host>:8089`
(from inside the xApp container use the host bridge/LAN/Tailscale IP).
The xApp pushes every RIC Indication to the WebUI backend
(`POST /api/ingest`); the browser receives them over SSE
(`GET /api/stream`) — no polling, no CDN, Python stdlib only.
Fallback: `python3 webui/server.py --jsonl results/kpi-monitor.jsonl`
tails the xApp JSONL instead.

The page shows live RSRP/RSRQ/SINR/CQI/bandwidth cards + history
charts per UE, all-UE table, RIC/E2-node status (submgr debug REST),
event log, and an E2SM-RC slice PRB quota slider: **Send RIC Control**
queues the command, the xApp polls `/api/control/next` and sends
Style 2 / Action 6 — watch RSRP move in realtime.
