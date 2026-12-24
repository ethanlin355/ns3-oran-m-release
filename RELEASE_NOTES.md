# v1.1.0 — R003 v03.00 alignment + E2SM-RC control

- Spec alignment: O-RAN.WG3.E2AP-R003-v03.00, E2SM-R003-v03.00,
  E2SM-KPM-R003-v03.00, E2SM-RC-R003-v03.00 (module OID arcs:
  E2AP version2, KPM version3, E2SM common/RC version1).
- New E2SM-RC RAN function (ID 3): Control Style 2 / Action 6
  slice PRB quota, header/message/outcome Format 1, hand-rolled
  APER codec validated byte-for-byte vs asn1tools goldens.
- RIC Control handling in libe2node: Acknowledge with outcome,
  Failure + Cause on invalid control; scenario maps dedicated
  PRB ratio to gNB TxPower (observable ~20 dB RSRP drop at 0).
- xApp: `--control_after_indications` / `--control_dedicated_prb`.
- Verified 2026-12-24 on VM hostnet+shim: E2 Setup (KPM+RC
  functions), subscription, 14 indications, control request ->
  acknowledge (tshark procedureCode 4), ACK in xApp, KPI effect.
  Codec tests: 30 checks pass.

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
