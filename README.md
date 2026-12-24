# RIC KPI Monitor: m-release RIC + ns3-mmWave v8.0 over E2AP v2 / E2SM-KPM v3

Step-by-step deployment: [TUTORIAL.md](TUTORIAL.md).

![Architecture](docs/architecture.svg)

Replaces the outdated Bronze-era ns-O-RAN tutorial stack
(https://openrangym.com/tutorials/ns-o-ran) with the newest stable
components that actually interoperate:

| Piece | Version |
|---|---|
| Near-RT RIC | O-RAN SC **m-release** (e2term/e2mgr 6.0.8, submgr 0.10.4, dbaas 0.6.5, rtmgr_sim + xapp-frame-py built from m-release) |
| RAN simulator | **ns3-mmWave v8.0** (ns-3.42), 1 static UE |
| E2 interface | **E2AP v2 + E2SM-KPM v3**, KPM Report Style 5 / Indication Format 3 (per-UE) |
| xApp | rewritten Python KPI monitor (`xapp/kpimon_xapp.py`) |

Newer O-RAN Alliance spec revisions (KPM v7/v8, E2AP v8/v9) exist on
paper, but no stable OSC RIC release implements them; m-release
components decode E2AP v2 / KPM v3, so that is the wire format here.

## What it reports (per UE, every 1 s)

`L1M.SS-RSRP.UEID` (dBm), `L1M.SS-RSRQ.UEID` (dB), `L1M.SS-SINR.UEID`
(dB), `CARR.WBCQI.UEID` (0-15), `RRU.BandwidthDl.UEID` (MHz, the
configured mmWave carrier bandwidth: 139 RB x 12 x 60 kHz = 100.08 MHz
at 28 GHz / numerology 2 - not allocated PRBs or throughput).

KPI derivation in the scenario (`ns3-mmwave/scratch/kpi-monitor-scenario.cc`):
mmWave PHY has no native RS measurement, so RSRP is derived from the DL
signal PSD chunk processor (mean active-band PSD x SCS = per-RE power),
SINR from the SINR chunk processor, RSRQ from
`10*log10(numRb * RSRP / RSSI)` with RSSI from signal+interference PSD,
CQI via `MmWaveAmc::CreateCqiFeedbackWbTdma` (same mapping the UE PHY
uses). Single LOS UE at 60 m is noise-limited: SINR ~46 dB, CQI pinned
at 15, RSRQ saturated near -10.79 dB. That is the model, not a bug;
use `--ueDistance` / `--movingUes` / `--numUes` for other regimes.

## Layout

- `ric/` - m-release RIC as a minimal Compose subset (dbaas, rtmgr_sim,
  submgr, e2mgr, e2term, python_xapp_runner; no appmgr/A1/O1/vespa).
  `docker-compose.yml` is the canonical bridge-network stack for a
  normal host; `docker-compose.hostnet.yml` + `docker-compose.shim.yml`
  are the variant that runs on this VM (see Limitations).
- `e2node/` - E2 node library (E2AP v2 codec from e2term's own generated
  code + hand-rolled KPM v3 APER codec; asn1c 0.9.28 only emits UPER).
- `sctp-shim/` - usrsctp LD_PRELOAD shim (see Limitations).
- `xapp/kpimon_xapp.py` - KPI monitor xApp (also in `ric/xApps/python/`).
- `ns3-mmwave/` - working tree: `scratch/kpi-monitor-scenario.cc` +
  `contrib/oran-interface/` overlay on upstream v8.0. Upstream v8.0
  headers miss `#include <map>` in 20 LTE/mmWave headers with newer
  libstdc++; the working tree has those one-line fixes.
- `run-e2e.sh` - restart e2term, start scenario, wait E2 Setup, start
  xApp, collect CSV/JSONL + pcap + tshark decode.
- `results/`, `pcap/` - verified run output.

## Run

```bash
cd ric && ./ricctl.sh up && ./ricctl.sh up-e2term && cd ..
./run-e2e.sh
```

Verified 2026-12-24: E2 Setup Request/Response, RIC Subscription
Request/Response (Style 5), 14 RIC Indications, xApp table + CSV/JSONL
(`results/kpi-monitor.csv`), tshark E2AP decode
(`results/tshark-e2ap-decode.txt`, `pcap/e2-kpimon.pcap`).

Wireshark: `tshark -r pcap/e2-kpimon.pcap -d udp.port==36421,sctp -Y e2ap`
(procedureCode 1=Setup, 8=Subscription, 5=Indication). tshark 4.2.2 has
a dissector assertion on short REALs in indications; the encoding is
asn1tools-valid and decoded by the xApp.

## Compatibility notes (what had to change vs the old tutorial code)

- E2 Setup must carry TransactionID (IE 49) and
  E2nodeComponentConfigAddition (IE 50, one NG component); m-release
  e2mgr rejects setup without IE 50 ("Empty
  E2nodeComponentConfigAddition-List").
- SCTP PPID 70, APER, RAN function ID 2, KPM OID
  1.3.6.1.4.1.53148.1.3.2.2.
- Subscription Response IE order 29,5,17 (submgr strict IE-order check).
- KPM Style 5 needs >=2 UE IDs in the subscription; xApp subscribes
  [1, 1001] and the dummy is never reported.
- e2mgr config needs top-level `loglevel: 4` or its logger is silent.
- Hostnet mode: every RIC service needs a distinct loopback IP
  (127.0.0.10/11/12/13/15/20) as RMR_SRC_ID + route endpoint, and a
  distinct RMR_CTL_PORT; sharing 127.0.0.1 breaks RMR routing.
- e2mgr rejects re-setup for 10 s after a RAN disconnects; run-e2e.sh
  outwaits it. A killed SCTP peer can wedge the userspace association,
  so run-e2e.sh restarts e2term first.

## Limitations

- Minimal RIC subset in Compose, not a full Kubernetes m-release
  deployment. Full RIC: 8-12 cores / 24-32 GB RAM / 100 GB disk.
  This stack + scenario: 4 cores / 8 GB minimum, 8 cores / 16 GB /
  80-100 GB comfortable.
- This VM's kernel has no SCTP (`CONFIG_IP_SCTP` unset) and no
  CAP_NET_ADMIN/CAP_NET_RAW, so: bridge networking is impossible
  (hostnet variant), SCTP runs over usrsctp UDP encapsulation via the
  LD_PRELOAD shim (real SCTP streams, PPID 70, tshark-decodable with
  decode-as), and packet capture uses the shim pcap tap instead of
  live capture. On a normal host with kernel SCTP, drop the shim and
  use the bridge Compose file; the E2 code is unchanged.
- RSRP/RSRQ are derived (above), bandwidth is configured carrier BW.
- Reporting period is simulation time; indications arrive as fast as
  the simulator runs.

## License

Original work in this repo: [Apache-2.0](LICENSE). Vendored
third-party components (notably `ric/`, AGPL-3.0) keep their own
licenses — see [NOTICE](NOTICE).
