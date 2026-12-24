# ns-3 port analysis: WINES ns-O-RAN fork (ns-3.38.rc1) → upstream ns3-mmwave v8.0 (ns-3.42)

Scope: analysis only, nothing built. Trees compared:

- `src/ns-o-ran-ns3-mmwave` — WINES fork, `VERSION`=3.38.rc1, master @ 8c42089 (2025-03-18)
- `src/ns3-mmwave-v8` — upstream nyuwireless-unipd, tag v8.0 @ 7071802, `VERSION`=3.42
- `src/sim-ns3-o-ran-e2` — `oran-interface` contrib module, m-release @ 5f547ae

Bottom line: the E2 delta is **small and concentrated** (~10 files). The public
mmWave/LTE helper API used by the scenarios is unchanged in v8. The port is
"re-apply the E2 delta onto v8", **not** "copy WINES files over v8" — most
differing files differ because of 3.38→3.42 upstream drift, and copying them
back would regress v8. The genuinely missing pieces in v8 that E2 code calls
are listed in §3; everything else E2-shaped is self-contained in the delta.

---

## 1. Exactly which WINES files carry E2 termination / KPM collection

### 1.1 Core: the two eNB net-devices (the E2 node itself)

`src/mmwave/model/mmwave-enb-net-device.{h,cc}` (gNB side) and
`src/lte/model/lte-enb-net-device.{h,cc}` (LTE eNB side). Both
`#include <ns3/oran-interface.h>` (mmwave .h:47, lte .h:36) and add:

| Function (WINES line) | Role |
|---|---|
| `KpmSubscriptionCallback(E2AP_PDU_t*)` (mmw cc:82, lte cc:94) | RIC subscription entry; calls `E2Termination::ProcessRicSubscriptionRequest`, then schedules `BuildAndSendReportMessage` |
| `SetE2Termination/GetE2Termination` (mmw cc:627/621, lte cc:1067/1061) | Setter is where RAN functions are registered: `RegisterKpmCallbackToE2Sm(200, KpmFunctionDescription, bind(KpmSubscriptionCallback))`; LTE device also registers RIC-control (RC) function |
| `BuildAndSendReportMessage(RicSubscriptionRequest_rval_s)` (mmw cc:1515, lte cc:1427) | Periodic loop (reschedules every `m_e2Periodicity` s): builds CU-UP / CU-CP / (mmWave only) DU indications, encodes via e2sim helpers, `m_e2term->SendE2Message(pdu)` |
| `BuildRicIndicationHeader(plmId, gnbId, cellId)` (mmw cc:664, lte cc:1111) | `KpmIndicationHeader` (gNB vs eNB node type) |
| `BuildRicIndicationMessageCuUp(plmId)` (mmw cc:691, lte cc:1135) | Per-UE PDCP/RLC volume, packets, delay, throughput from `MmWaveBearerStatsCalculator` (LCID 3) + RLC reporting counters |
| `BuildRicIndicationMessageCuCp(plmId)` (mmw cc:939, lte cc:1345) | Active-UE mean, DRB count, and **L3 SINR serving/neighbour** (`m_l3sinrMap`, `L3RrcMeasurements::ThreeGppMapSinr`) |
| `BuildRicIndicationMessageDu(plmId, nrCellId)` (mmw cc:1125 only) | Per-UE/cell MAC PDU counts, QPSK/16QAM/64QAM, MCS bins, **SINR bins**, PRB usage (`macPrb`), RLC buffer — all from `MmWavePhyTrace` DU calculator |
| `RegisterNewSinrReading(imsi, cellId, sinr)` (+ callback wrapper mmw cc:352/362; lte cc:902) | Fills `m_l3sinrMap`. mmWave device connects in `DoInitialize` (cc:325) to trace `/NodeList/*/DeviceList/*/LteEnbRrc/NotifyMmWaveSinr`; LTE device receives it via `ReportCurrentCellRsrpSinr` (lte cc:887, rsrp arg currently **discarded**) |
| `SaveActiveUes/ComputeMeanUes/GetImsiString` (mmw cc:913/923/644, lte cc:1319/1329/1091) | CU-CP helpers |
| Attributes added in `GetTypeId` | `E2Termination`, `E2PdcpCalculator`, `E2RlcCalculator`, `E2Periodicity` (default 0.1 s), `EnableCuUpReport`, `EnableCuCpReport`, `ReducedPmValues`, `EnableE2FileLogging`; mmWave also `E2DuCalculator`, `EnableDuReport` (default true; CU-UP/CP default false on mmWave, true on LTE); LTE also `ControlFileName`, `UseSemaphores` |
| `UpdateConfig` (mmw cc:~470, lte cc:~940) | If `m_e2term`: `Simulator::Schedule(0, &E2Termination::Start, m_e2term)`, or offline CSV mode (`EnableE2FileLogging`: writes `cu-up/cu-cp/du-cell-<id>.txt`, first report at 500–800 µs) |

LTE-only extras (RIC control / traffic steering, droppable for a KPI-monitor
port): `ControlMessageReceivedCallback` (cc:434, TS/QoS via
`RicControlMessage`), `ReadControlFile` (cc:128), `GetUeQoS/SetUeQoS`
(cc:403/380), `GetCurrentDirectory` (cc:112).

mmWave-only extras (energy/BS-state research, droppable):
`TurnOn/TurnIdle/TurnSleep/TurnOff`, `Get/SetBsState`, `Get/SetNUeGoodSinr`,
`Get/SetClosestUePos/Time`, `Get/SetTurnOffTime`, `GetMacPdu/VolumeCellSpecific`,
`Getl3sinrMap`, `GetRlcBufferOccupancy` (cc:100–215, 1104), plus
`src/mmwave/helper/energy-heuristic.{h,cc}` (WINES-only file, in mmwave
CMakeLists:8/82). These call RRC methods that don't exist in v8 (§3).

### 1.2 Wiring: MmWaveHelper

`src/mmwave/helper/mmwave-helper.{h,cc}`:

- Attributes (cc:283–312): `E2ModeNr` (true), `E2ModeLte` (true), `E2TermIp`
  (default `10.244.0.240`), `E2Port` (36422), `E2LocalPort` (38470),
  `E2Periodicity` (0.1). Members h:516–521.
- `InstallEnbDevice` path (cc:2191–2207): if `m_e2mode_nr`, per gNB
  `CreateObject<E2Termination>(m_e2ip, m_e2port, m_e2localPort+cellId, gnb_id, plmnId)`
  and `device->SetAttribute("E2Termination"/"E2Periodicity"/"E2PdcpCalculator"/"E2RlcCalculator", …)`.
  Same for LTE in `InstallLteEnbDevice` path (cc:2502–2517).
- `EnableE2PdcpTraces/GetE2PdcpStats` (cc:3184/3207),
  `EnableE2RlcTraces/GetE2RlcStats` (cc:3214/3237): create separate
  `MmWaveBearerStatsCalculator("E2PDCP"/"E2RLC")` (+LTE twins), epoch =
  E2 periodicity, registered with the bearer-stats connector.
- Trivia: `Set/GetBasicCellId` (cc:385/392), `GetStartTime` (cc:3300).

Note: helper does **not** set `E2DuCalculator` on the device in the lines
above — check where `m_e2DuCalculator` gets populated before relying on DU
reports (grep `E2DuCalculator` only hits the attribute definition); DU report
code dereferences it, so the port must wire `MmWavePhyTrace` explicitly.

### 1.3 KPM collection plumbing

- `src/mmwave/helper/mmwave-bearer-stats-connector.{h,cc}`:
  `EnableE2PdcpStats/EnableE2RlcStats` (cc:310/321) + `m_e2PdcpStatsVector/
  m_e2RlcStatsVector` (h:444/446); the rest of the delta is mechanical:
  every `Config::ConnectFailSafe(.../LteRlc|TxPDU|RxPDU, LtePdcp...)` block is
  duplicated for the E2 calculators (cc:774–1363, ~14 sites). Port = re-apply
  those blocks; trace paths still exist in v8.
- `src/mmwave/helper/mmwave-phy-trace.{h,cc}`: WINES adds the whole DU
  aggregation layer on top of v8's file-writing trace: `UpdateTraces
  (RxPacketTraceParams)` (cc:242) binning per (RNTI,cellId) — PDU counts,
  initial/retx, volume, QPSK/16/64QAM by MCS, MCS bins 0-4…25-29, **SINR bins**
  (<-6, -6..0, 0..6, 6..12, 12..18, 18..24, >24 dB from `params.m_sinr`),
  `m_macNumberOfSymbols` — plus `GetMac*UeSpecific` getters (cc:536–676),
  `ResetPhyTracesForRntiCellId` (cc:474), `GetLastResetTime` (cc:524),
  map helpers (cc:340–386). `RxPacketTraceUeCallback` must call
  `UpdateTraces` (verify when porting; v8's callback only writes the file).
- `src/lte/helper/mmwave-bearer-stats-calculator.{h,cc}` (WINES location):
  same class as v8's, plus `ResetResultsForImsiLcid(imsi, lcid)` (h:348)
  used by both net-devices after each report.
- `src/lte/model/lte-rlc.{h,cc}` + `lte-rlc-{am,tm,um,um-lowlat}.cc`:
  reporting-period counters `m_txPacketsInReportingPeriod/
  m_txBytesInReportingPeriod`, getters + `ResetRlcCounters()` (lte-rlc.h:193–206,
  init lte-rlc.cc:110), incremented in each RLC variant's Tx path
  (am cc:247, tm cc:85, um-lowlat cc:127, um cc:114).
- `src/lte/model/lte-enb-rrc.{h,cc}`: accessors the E2 code needs —
  `LteEnbRrc::GetUeMap()` (cc:3565), `UeManager::GetDrbMap()` (cc:2475),
  `GetRlcMap()` (cc:2481), `GetMmWaveCellId()` (cc:2429); HO-control set
  `m_e2ControlledUes` (h:2046) + `TakeUeHoControl` (cc:4470),
  `PerformHandoverToTargetCell` (cc:4478), `GetAllowHandoverTo` (cc:6126),
  `SetSecondaryCellHandoverAllowedStatus` (cc:6109),
  `EvictUsersFromSecondaryCell` (cc:6132), `IsRandomAccessCompleted`
  (cc:6092 + cmac-sap wrapper cc:116).
- `src/lte/helper/lte-helper.cc` `EnableDlPhyTraces` (cc:1660–1692): WINES
  additionally connects every `LteEnbNetDevice` to
  `.../LteComponentCarrierMapUe/*/LteUePhy/ReportCurrentCellRsrpSinr`
  → `LteEnbNetDevice::ReportCurrentCellRsrpSinr`. (Scenario must call
  `lteHelper->EnablePhyTraces()` or LTE SINR never arrives — scenario-zero
  does, lines ~540.)

### 1.4 Build glue

- `${liboran-interface}` added to `LIBRARIES_TO_LINK` in
  `src/mmwave/CMakeLists.txt:153`, `src/lte/CMakeLists.txt:373`, and both
  `examples/CMakeLists.txt` (mmwave:28, lte:33).
- `oran-interface` itself is **not in either tree**: it must be placed in
  `contrib/oran-interface` (both trees' `contrib/` are empty). Its
  CMakeLists does `find_external_library(e2sim … SEARCH_PATHS
  /usr/local/include/e2sim)` and **silently returns** if e2sim isn't
  installed — then `${liboran-interface}` is undefined and lte/mmwave fail
  to link. Install e2sim first, verify configure log prints the dirs.
  oran-interface links only `${libcore}` + e2sim, so no cycle with lte.
- Circularity to be aware of: lte → oran-interface, mmwave → lte +
  oran-interface. Fine as long as oran-interface stays core-only.

### 1.5 Scenarios (WINES `scratch/`, absent in v8)

`scenario-zero.cc` (562 lines) is the reference; one/two/three/five are
bigger variants (7 or 13 mmWave eNBs, frequency selectable
850 MHz/20 MHz, 3.5 GHz/20 MHz, 28 GHz/100 MHz with ISD 1000/1000/200 m,
TCP+UDP OnOff mixes, eMBB/URLLC splits). Scenario-zero specifics in §5.

---

## 2. oran-interface (m-release) API the port codes against

- `model/oran-interface.h`: `E2Termination(ricAddress, ricPort, clientPort,
  gnbId, plmnId)` (h:51), `Start()` (h:70, spawns e2sim thread),
  `RegisterKpmCallbackToE2Sm(ranFunctionId, Ptr<FunctionDescription>,
  SubscriptionCallback)` (h:85), `RegisterSmCallbackToE2Sm` (h:102),
  `ProcessRicSubscriptionRequest(E2AP_PDU_t*) → RicSubscriptionRequest_rval_s
  {requestorId, instanceId, ranFuncionId, actionId}` (h:109/133),
  `SendE2Message(E2AP_PDU*)` (h:133). This matches WINES usage as-is.
- `model/kpm-indication.h`: `KpmIndicationHeader(GlobalE2nodeType::{gNB,eNB},
  KpmRicIndicationHeaderValues{m_gnbId, m_nrCellId, m_plmId, m_timestamp})`
  (h:49–98); `KpmIndicationMessage(KpmIndicationMessageValues{m_cellObjectId,
  m_pmContainerValues, m_cellMeasurementItems, m_ueIndications})` (h:219–238);
  `MeasurementItemList(ueId)` + `AddItem<T>(name, value)` (h:116–137) — this
  is the generic escape hatch for new KPI names (RSRP etc.) without touching
  ASN.1, as long as the xApp subscribes/decodes by name.
- `helper/{indication,lte-indication,mmwave-indication}-message-helper.h`:
  `MmWaveIndicationMessageHelper(type::{CuCp,CuUp,Du}, isOffline,
  reducedPmValues)`, `FillCuUpValues/AddCuUpUePmItem`,
  `FillCuCpValues/AddCuCpUePmItem`, `FillDuValues/AddDuUePmItem(…18 longs…)/
  AddDuCellPmItem/AddDuCellResRepPmItem`, `CreateIndicationMessage()`.
  WINES net-devices call exactly these — signature check against m-release
  headers is the main compile-risk item, not ns-3 itself.

---

## 3. v8 API changes that break a naive copy (and what doesn't break)

Does **not** break (identical signatures in v8): `MmWaveHelper::
InstallEnbDevice/InstallLteEnbDevice/InstallMcUeDevice` (h:107–110),
`AttachToClosestEnb` 2- and 3-arg (h:228/232), `AddX2Interface` all overloads
(h:308–310), `EnableTraces`, `SetPathlossModelType`,
`LteEnbRrc::GetRntiFromImsi/GetImsiFromRnti` (h:1277/1279),
`MmWaveEnbNetDevice::Get/SetBandwidth, GetCellId, GetPhy/GetMac/GetRrc,
SetCcMap` (h:74–97). Scenario code ports verbatim modulo E2 attributes.

Breaks / must re-add (called by WINES E2 code, absent in v8):

1. `MmWaveBearerStatsCalculator` **moved**: WINES `src/lte/helper/`, v8
   `src/mmwave/helper/` (CMakeLists mmwave:85). Same namespace
   (`ns3::mmwave`), same getters; include `<ns3/mmwave-bearer-stats-calculator.h>`
   still works. But v8 version lacks `ResetResultsForImsiLcid` — re-add it
   (and don't copy the WINES file over, or the lte CMakeLists will double-build it).
2. `LteRlc::GetTxPacketsInReportingPeriod/GetTxBytesInReportingPeriod/
   ResetRlcCounters` — absent in v8; re-add counters (§1.3) or drop those
   CU-UP fields.
3. `LteEnbRrc::GetUeMap`, `UeManager::GetDrbMap/GetRlcMap/GetMmWaveCellId` —
   absent in v8 (`m_ueMap` h:1777, `m_drbMap` h:583 are private; only
   `GetUeManager(rnti)` h:982 exists). Re-add the four trivial accessors.
4. HO-control/energy RRC methods (§1.3) — absent; only needed if porting
   RIC-control/energy features. **Recommend dropping** for KPI monitor.
5. `MmWavePhyTrace` DU aggregation (§1.3) — absent; re-apply onto v8 file.
   v8 `RxPacketTraceParams` (mmwave-phy-mac-common.h:356–373) still has
   `m_rnti, m_cellId, m_numSym, m_tbSize, m_mcs, m_rv, m_sinr, m_sinrMin` —
   everything `UpdateTraces` needs.
6. C++ standard: ns-3.42 requires C++20
   (`build-support/macros-and-definitions.cmake:69`
   `CMAKE_CXX_STANDARD_MINIMUM 20`); 3.38-era code with e.g. removed
   `std::result_of`/dynamic exception specs will fail — the E2 delta itself
   looks clean, but expect small fixups. CMake minimum also rose
   (3.10→3.13 in top CMakeLists).
7. `encode_e2apv1.hpp` include in WINES mmwave-enb-net-device.cc:38 comes
   from e2sim install, not ns-3 — same requirement in v8 port.
8. Everything else differing between trees (wifi, lr-wpan, most of lte/mmwave
   model files, tests) is upstream 3.38→3.42 drift — **do not port**.

---

## 4. Real per-UE KPI sources in v8 (file:line)

### RSRP
- **LTE carrier (real, ready):** `LteUePhy::GenerateCqiRsrpRsrq(sinr)`
  (src/lte/model/lte-ue-phy.cc:483) computes RSRP as mean RS received power
  per RE (cc:520–535, `m_rsReceivedPower` PSD × 180 kHz/12) and fires trace
  `ReportCurrentCellRsrpSinr(cellId, rnti, rsrp_W, avSinr_linear, ccId)`
  (cc:549; trace source cc:245, typedef lte-ue-phy.h:280/585). Note units:
  **watts, linear** — convert `10*log10(rsrp)+30` for dBm. Sample period
  attribute `RsrpSinrSamplePeriod`.
- **mmWave carrier (no real RSRP):** `MmWaveUePhy` has a trace with the same
  name (mmwave-ue-phy.cc:120) but `GenerateDlCqiReport` fires it as
  `m_reportCurrentCellRsrpSinrTrace(m_imsi, newSinr, newSinr)` (cc:900) —
  SINR passed twice, **there is no RS-power measurement in the mmWave PHY**
  (RS chunk processors are commented out in mmwave-helper.cc:885–897;
  `MmWaveUePhy::DoSetRsrpFilterCoefficient` is a stub, cc:993).
  Honest options: (a) report LTE-anchor RSRP (McUe has both stacks);
  (b) derive mmWave RSRP from received data PSD via the existing but unwired
  `MmWaveSpectrumPhy::AddDataPowerChunkProcessor` (mmwave-spectrum-phy.cc:980)
  + a new `mmWaveChunkProcessor` callback on the UE DL PHY — PSD [W/Hz] per
  band → per-RE power = PSD × SCS (60/120 kHz), average over bands → dBm.
  That's a derived "SSB/CSI-RS-equivalent" RSRP; label it as such.
  Do **not** relabel SINR as RSRP.

### RSRQ / RSSI
- **LTE (real):** same `GenerateCqiRsrpRsrq` computes RSRQ from PSS:
  `rsrq_dB = 10*log10(pssPsdSum / rssiSum)` with
  `rssiSum = Σ 2·(interference+signal per RE)` (cc:558–610), accumulated in
  `m_ueMeasurementsMap`; `LteUePhy::ReportUeMeasurements()` (cc:810) fires
  trace `ReportUeMeasurements(rnti, cellId, avg_rsrp_dBm, avg_rsrq_dB,
  isServing, ccId)` (cc:843; trace source cc:287) every
  `UeMeasurementsFilterPeriod`, and reports to UE RRC (→ eNB measurement
  reports, quantized via `EutranMeasurementMapping::{Dbm2RsrpRange,
  Db2RsrqRange}` lte-common.cc:245/261, ranges 0–97 / 0–34).
  **Best single hook for RSRP+RSRQ together: this trace.**
- **mmWave:** no RSRQ/RSSI. Derive: RSRQ = N_RB · RSRP / RSSI; with derived
  RSRP (above) and SINR, RSSI ≈ RSRP·N_RB·(1+1/SINR) is circular — instead
  measure RSSI from the same power chunk processor (total PSD incl.
  interference+noise is what `mmWaveInterference` power processors see;
  verify signal-only vs total when wiring). If that proves signal-only,
  report RSRQ only for LTE carrier and SINR for mmWave — don't fabricate.

### SINR
- **mmWave serving/neighbour (already plumbed to E2):** UE PHY data SINR →
  `MmWaveEnbPhy` collects `m_sinrMap`, periodically sends X2
  `UeImsiSinrUpdate` (mmwave-enb-phy.cc:896–923) → `LteEnbRrc::
  DoRecvUeSinrUpdate` (lte-enb-rrc.cc:3982) fires trace `NotifyMmWaveSinr
  (imsi, cellId, sinr_linear)` (cc:4005; typedef lte-enb-rrc.h:1245) →
  WINES `RegisterNewSinrReading` → CU-CP L3 SINR. Linear units; dB =
  `10*log10`. Also per-TB: `RxPacketTraceParams.m_sinr/m_sinrMin`
  (mmwave-phy-mac-common.h:369) via `RxPacketTraceUe/Enb` traces
  (mmwave-spectrum-phy.cc:103/107) — source of DU SINR bins.
- **LTE:** `avSinr` in the RSRP trace above; UL: `LteEnbPhy::ReportUeSinr`
  trace (lte-enb-phy.cc:214). mmWave UL: `MmWaveEnbPhy` `UlSinrTrace`
  (mmwave-enb-phy.cc:155, fired cc:1349 — also SINR twice, imsi=0).

### CQI / MCS
- **mmWave DL CQI (real, per UE):** `MmWaveUePhy::CreateDlCqiFeedbackMessage
  (sinr)` (mmwave-ue-phy.cc:838) → `MmWaveAmc::CreateCqiFeedbackWbTdma(sinr,
  mcs)` (mmwave-amc.cc:196) returns wideband CQI 0–15 and MCS;
  `DlCqiInfo{m_rnti, m_wbCqi}` (mmwave-control-messages.h:101) sent to eNB MAC
  (`MmWaveEnbMac` cc:765) → scheduler `m_wbCqiRxed[rnti]` (flex-tti
  cc:367–400), MCS via `MmWaveAmc::GetMcsFromCqi` (mmwave-amc.cc:119) into
  `UeInfo.m_dlMcs/m_ulMcs` (scheduler h:108). No trace exposes CQI today —
  cheapest honest hook: record last CQI/MCS per RNTI in
  `MmWaveFlexTtiMacScheduler::DoSchedDlCqiInfoReq` or in `MmWaveEnbMac`
  on receipt, expose getter for the E2 DU report. MCS distribution already
  exists via DU bins (§1.3).
- **LTE DL CQI:** `LteUePhy::CreateDlCqiFeedbackMessage` (lte-ue-phy.cc:710),
  wideband+subband, same pattern.

### Channel bandwidth / PRBs
- **mmWave carrier BW:** `MmWavePhyMacCommon` attribute `Bandwidth` Hz
  (default 200 MHz, mmwave-phy-mac-common.cc:53), `SetBandwidth` →
  `m_numRbs = ceil(bw / m_rbWidth)` (cc:139–146); numerology 2/3 only
  (60/120 kHz SCS, RB width 720 kHz/1.44 MHz, cc:103–137).
  Getters: `GetBandwidth()` Hz (h:571), `GetNumRb()` (h:554),
  `GetRbWidth()` (h:546). Per-cell: `MmWaveComponentCarrier::
  GetBandwidthInRb()` (mmwave-component-carrier.cc:104).
  ⚠️ `MmWaveEnbNetDevice::GetBandwidth()` (v8 cc:174) returns the stale
  `m_Bandwidth` uint8 "in RBs (?)" — **don't use it**; go through
  CC → `GetConfigurationParameters()` (PhyMacCommon).
  Example: 100 MHz @ numerology 2 → ceil(100e6/720e3)=139 RBs (matches WINES
  DU comment "139 PRBs, 60 kHz SCS", mmwave-enb-net-device.cc:1209);
  scenario-zero's 20 MHz → 28 RBs.
- **LTE carrier BW:** `ComponentCarrier::GetDl/UlBandwidth()` in RBs
  (component-carrier.h:62/72; helper default 100 RB = 20 MHz,
  mmwave-helper.cc:324). RB→Hz: ×180 kHz.
- **PRB usage (per UE):** TDMA only — all RBs per symbol; WINES DU derives
  avg PRBs = `macNumberOfSymbols/denominator × numRb` (cc:1202–1217) from
  `MmWavePhyTrace` symbol counts. Keep that, but replace hard-coded 139 with
  `GetNumRb()`.

---

## 5. Recommended scenario (varying RSRP/RSRQ/SINR/CQI/BW)

Base it on scenario-zero (NSA: 1 LTE anchor + mmWave gNBs, McUe), scaled
down for the tight VM and fixed so values actually move:

- **Topology:** 1 LTE eNB + **3 mmWave gNBs** (triangle, ISD 200 m at
  28 GHz/100 MHz *or* ISD 1000 m at 3.5 GHz/20 MHz — pick 28 GHz/100 MHz/
  numerology 2 for real mmWave BW=139 RB and strong distance sensitivity;
  scenario-one/three/five already have this branch). Heights: gNB 10 m,
  UE 1.5 m (scenario-zero uses 3 m for both — raise gNB).
  Pathloss `ThreeGppUmiStreetCanyon` + channel condition model (as
  scenario-zero:366), `ThreeGppChannelModel::UpdatePeriod=100 ms`.
- **UEs:** 9 McUe (3/gNB), `AttachToClosestEnb(mc, mmWave, lte)`,
  `UseIdealRrc=true`, HARQ on. Mobility: `RandomWalk2dOutdoorMobilityModel`
  speed 2–4 m/s (scenario-zero:460) **plus** 2–3 UEs on deterministic
  `WaypointMobilityModel` radial paths (near→cell-edge→neighbour) so
  RSRP/SINR/CQI sweep monotonically and handover/neighbour SINR appear;
  pure random walk in 2 s barely moves (scenario-zero simTime=2 s is too
  short to see variation).
- **Traffic:** DL UDP full-buffer per UE (scenario-zero: UdpClient 1280 B /
  500 µs ≈ 20 Mb/s/UE) — needed so CQI/MCS/PRB/PDCP counters are non-zero;
  add UL OnOff for 1/3 of UEs if UL KPIs wanted. Start apps at 100 ms.
- **Duration/periodicity:** simTime **10 s**, `indicationPeriodicity=0.1`
  (100 indications/cell), E2 on for both NR+LTE (`e2nrEnabled/e2lteEnabled`),
  DU+CU-UP+CU-CP on, `reducedPmValues=false` while debugging.
  10 s × 3 gNB × 9 UE at 100 MHz is the main CPU risk — if too slow, cut to
  5 s / 6 UE before cutting periodicity.
- **KPI wiring to add in port:** LTE RSRP/RSRQ from `ReportUeMeasurements`
  trace → store per (imsi,cellId) in `LteEnbNetDevice` (extend
  `ReportCurrentCellRsrpSinr` to keep rsrp instead of discarding it);
  mmWave SINR from existing `NotifyMmWaveSinr` map; CQI/MCS last-value per
  RNTI from scheduler/MAC (§4); BW/PRB from PhyMacCommon `GetBandwidth/
  GetNumRb` + DU symbol-derived PRB usage. Emit as new
  `MeasurementItemList::AddItem<double>("RSRP"/"RSRQ"/"SINR"/"CQI"/
  "BandwidthMHz", …)` per UE (names TBD with xApp side) in CU-CP or DU
  indication — no ASN.1 change needed.
- **Sanity checks before RIC:** run once with `enableE2FileLogging=true`
  (offline CSV, no RIC needed) and confirm RSRP ≈ -140…-70 dBm varying,
  RSRQ ≈ -20…-3 dB, SINR dB crossing MCS bins, CQI 1–15 not pinned,
  BW constant 100 MHz/139 RB. Then same run against RIC + Wireshark
  (SCTP PPID 70, E2AP) to verify subscription→indication flow.

Port order: (1) contrib/oran-interface + e2sim install check;
(2) CMake links; (3) RRC accessors + RLC counters + bearer-calculator reset;
(4) phy-trace DU aggregation; (5) bearer-connector E2 blocks;
(6) helper E2 attributes/wiring (+ wire E2DuCalculator!);
(7) net-device E2 code minus energy/HO-control; (8) scenario;
(9) new KPI hooks (§4). Expect compile iterations mainly at (7) against
m-release indication-helper signatures and C++20.
