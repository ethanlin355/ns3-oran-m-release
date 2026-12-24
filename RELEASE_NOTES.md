# v1.0.0 — m-release RIC + ns3-mmWave KPI monitor

First release. Verified end-to-end 2026-12-24 on Ubuntu 22.04
(kernel SCTP, Docker bridge) and on a restricted VM (hostnet +
usrsctp shim).

## Stack
- O-RAN SC **m-release** Near-RT RIC, minimal Compose subset
  (e2term/e2mgr 6.0.8, submgr 0.10.4, dbaas 0.6.5, rtmgr_sim +
  xapp-frame-py built from m-release)
- **ns3-mmWave v8.0** (ns-3.42) scenario + `contrib/oran-interface`
- **E2AP v2 / E2SM-KPM v3**, Report Style 5, per-UE
  RSRP / RSRQ / SINR / CQI / bandwidth
- Rewritten Python KPI monitor xApp (table + CSV + JSONL)

## Verified
- 1 static UE: E2 Setup -> Subscription -> 14 RIC Indications
- Scenario Zero (1 LTE eNB + 4 mmWave gNBs, 12 moving UEs, 20 s):
  19 indications, 228 KPI rows, Wireshark E2AP capture
  (setup/subscription/indication procedure codes 1/8/5)
- Step-by-step deployment + xApp onboarding: see TUTORIAL.md

## Notes
- Bandwidth = configured carrier (100.08 MHz); RSRP/RSRQ derived
  from mmWave DL PHY PSD. See README Limitations.
- Binaries (pcap, plot PNG) are not in git; regenerate with
  `run-scenario-zero.sh` + `plot_scenario_zero.py`.
