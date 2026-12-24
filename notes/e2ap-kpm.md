# E2AP / E2SM-KPM compatibility: ns-3 (e2sim) ↔ OSC m-release RIC ↔ Python KPI xApp

Scope: code inspection only (no build/install). Paths relative to `~/workspace/oran-kpimon/src/`.
Versions in play: e2sim/sim-ns3 = E2AP v1-era + E2SM-KPM v1 (PF containers);
ric-plt-e2/submgr m-release = E2AP v2/v3-era (TransactionID, E2nodeComponentConfig*);
ric-app-kpimon-go m-release = E2AP v2 / KPM v2; srsRAN Python xApp = KPM v3 module
(`e2sm-kpm-v4.00.asn`, OID arc version3) + E2SM common v5.00, report styles 1–5,
indication formats 1–3. Target assumed: Python xApp, report style 5.

## TL;DR blockers (in wire order)

1. **E2Setup will be dropped by m-release e2term**: it requires a `TransactionID`
   IE (id 49); e2sim's setup request has only GlobalE2node-ID + RANfunctionsAdded,
   and its generated types don't even know id 49.
2. **RAN function ID mismatch**: Python xApp hardcodes KPM `ran_func_id = 2`;
   sim-ns3 example registers KPM as 200. Advertise/register **2**.
3. **KPM payload incompatibility**: e2sim/sim-ns3 encode KPM v1
   (header w/ GlobalE2node-ID, message Format1 = cellObjectID + PF containers,
   action definition Format1-only w/ cellObjID, report style 1 only, dummy OID
   "OID123"). Python xApp decodes KPM v3 (header Format1 = colletStartTime only,
   indication Format3 for style 5, action Format5). RIC platform is E2SM-agnostic
   and will route the bytes, but the xApp cannot decode v1 payloads.
4. **Subscription response**: ns-3 path hardcodes `RANfunctionID = 0` in the
   response; the other e2sim generator omits RANfunctionID entirely, which
   submgr rejects (missing IE + strict IE-order check on by default).
5. **SCTP PPID**: e2sim sends with plain `send()` (PPID 0); E2AP PPID is 70 and
   e2term sends with `htonl(70)`. e2term receive path does not check PPID, so it
   likely works, but Wireshark auto-dissection and spec compliance need PPID 70.

## 1. Exact IEs needed

Transport: SCTP to e2term port 36421 (`srsran-oran-sc-ric/ric/configs/e2term.conf:12`),
PPID 70 (`ric-plt-e2/RIC-E2-TERMINATION/sctpThread.cpp:51,1389`).
e2sim currently: `send()` no PPID (`ns-o-ran-e2-sim/e2sim/src/SCTP/e2sim_sctp.cpp:224-237`);
only X2AP PPID constant exists (`ns-o-ran-e2-sim/e2sim/src/DEF/e2sim_defs.h:29-30`).
Fix: `sctp_sendmsg(..., htonl(70), stream 0, ...)`.

All E2AP PDUs are APER (`ATS_ALIGNED_BASIC_PER`) both sides:
e2term decode `ric-plt-e2/.../sctpThread.cpp:1582`, e2sim handler
`ns-o-ran-e2-sim/e2sim/src/messagerouting/e2ap_message_handler.cpp:38-45`.
Procedure codes agree for the needed procedures (E2setup=1, RICindication=5,
RICsubscription=8, RICsubscriptionDelete=9) in both generated `ProcedureCode.h`;
e2term additionally has 10/11/12. ProtocolIE IDs 1–32 agree; e2term adds
33–61 (`ric-plt-e2/.../3rdparty/oranE2/ProtocolIE-ID.h:70-92`) vs e2sim stopping
at 32 (`ns-o-ran-e2-sim/e2sim/src/ASN1c/ProtocolIE-ID.h`, id-RICcontrolOutcome=32).

### E2SetupRequest (initiating, procedureCode 1, criticality reject)
Required for m-release e2term + e2mgr to accept and name the node, in this order:
- `id-TransactionID` (49), criticality reject, INTEGER — **mandatory in practice**:
  `collectSetupRequestData` returns -1 without it and the setup is dropped
  (`ric-plt-e2/.../sctpThread.cpp:2126-2171`, esp. 2157-2164; caller rejects
  `transactionID < 0` at 2251-2256). IE exists in e2term types
  (`ric-plt-e2/.../oranE2/ProtocolIE-Field.h:235-239`) but not e2sim types
  (`ns-o-ran-e2-sim/.../ASN1c/ProtocolIE-Field.h:164-166`: only GlobalE2node-ID,
  RANfunctions-List).
- `id-GlobalE2node-ID` (3), criticality reject, CHOICE `gNB` →
  GlobalE2node-gNB-ID { global_gNB_ID { plmn_id OCTET STRING(3) BCD,
  gnb_id CHOICE gnb-ID BIT STRING(22..32) }, gNB_CU_UP_ID/gNB_DU_ID absent for a
  monolithic gNB }. e2term derives the RAN name / RMR meid from this
  (`ric-plt-e2/RIC-E2-TERMINATION/BuildRunName.h:120-155`: `gnb_<mcc>_<mnc>_<hex id>`,
  `gnbc_`/`gnbd_` prefixes if CU-UP/DU IDs present). The xApp must subscribe using
  exactly this meid as `e2_node_id`. e2sim already builds this IE
  (`ns-o-ran-e2-sim/e2sim/src/encoding/encode_e2apv1.cpp:189-200`) but note
  `bits_unused = 8 - size_gnb_id` with size 4 ⇒ 28-bit ID, and gnb_id/plmn_id are
  raw caller bytes (`encode_e2apv1.cpp:164-187`, fed from strings in
  `ns-o-ran-e2-sim/e2sim/src/base/e2sim.cpp:145-151`) — caller must pass 4 raw
  gNB-ID bytes + 3 BCD PLMN bytes, not ASCII digits.
- `id-RANfunctionsAdded` (10), criticality reject, RANfunctions-List of
  RANfunction-ItemIEs (id 8, criticality reject) each
  { ranFunctionID, ranFunctionDefinition OCTET STRING (KPM RANfunction-Description,
  §2), ranFunctionRevision }. e2sim already emits this
  (`encode_e2apv1.cpp:202-226`), revision hardcoded 2 (`e2sim.cpp:145`).
  e2term itself no longer parses the list (commented out,
  `sctpThread.cpp:2145-2156`); it forwards the PDU as XML to e2mgr, which stores
  it in RNIB for xApp discovery — so definition bytes must still be valid KPM v3.
- Optional: `id-E2nodeComponentConfigAddition` (50) — omit for monolithic gNB.

E2SetupResponse (from RIC) will contain TransactionID + GlobalRIC-ID +
RANfunctionsAccepted (+/- Rejected). e2sim's decoder types lack TransactionID;
APER open-type IE container should skip unknown IEs, and the handler only logs
setup success (`e2ap_message_handler.cpp:49-65`), but this must be verified —
regenerating e2sim E2AP types (§3) removes the risk.

### RICsubscriptionRequest (RIC → ns-3, procedureCode 8)
Submgr packs exactly 3 IEs in order, all criticality reject
(`ric-plt-submgr/e2ap/libe2ap_wrapper/E2AP_if.c:124-235`):
1. `id-RICrequestID` (29): { ricRequestorID, ricInstanceID } — ricInstanceID is
   the E2EventInstanceId; e2term copies it into RMR `sub_id` on indications
   (`sctpThread.cpp:2488`), and the xApp looks the subscription up by it
   (`srsran-oran-sc-ric/xApps/python/lib/xAppBase.py:165-183`). Must be echoed
   verbatim in response + every indication.
2. `id-RANfunctionID` (5): must equal advertised KPM id (**2**, see §2).
3. `id-RICsubscriptionDetails` (30): { ricEventTriggerDefinition OCTET STRING =
   KPM EventTriggerDefinition Format1 { reportingPeriod ms }
   (`srsran-oran-sc-ric/xApps/python/lib/asn1/e2sm_kpm_packer.py:11-14`;
   ASN `e2sm-kpm-v4.00.asn:329-341`), ricAction-ToBeSetup-List with one item
   (id 19, criticality ignore) { ricActionID=1, ricActionType=report,
   ricActionDefinition OCTET STRING = KPM ActionDefinition style 5 (below),
   ricSubsequentAction absent } }.
   xApp side: action_id=1, type "report", one action
   (`xAppBase.py:117-127`); subscription goes via submgr REST, not RMR
   (`xAppBase.py:56-60,125-127`).

KPM ActionDefinition for style 5 (`e2sm_kpm_packer.py:110-125`;
ASN `e2sm-kpm-v4.00.asn:346-391`): SEQUENCE { ric-Style-Type=5,
actionDefinition-Format5 { matchingUEidList (SIZE 2..65535 — at least 2 UEs!),
subscriptionInfo = Format1 { measInfoList [{measType=measName, labelInfoList
[{noLabel}]}], granulPeriod } } }. The ≥2 constraint is why the sample xApp
appends a dummy UE id (`kpm_mon_xapp.py:84-91`). ns-3 side must APER-decode this
OCTET STRING itself; current sim-ns3 code ignores trigger/action definitions
entirely (`sim-ns3-o-ran-e2/model/oran-interface.cc:205-245`, "TODO How to decode
this field?", accepts first report/insert action).

### RICsubscriptionResponse (ns-3 → RIC, successfulOutcome, procedureCode 8)
Submgr requires, in exact order (strict order check default on,
`E2AP_if.c:32-35,85`): `id-RICrequestID` (29, echoed) at index 0,
`id-RANfunctionID` (5, =2) at index 1, `id-RICactions-Admitted` (17) at index 2
with RICaction-Admitted-Item (id 14) { ricActionID=1 }; optional
`id-RICactions-NotAdmitted` (18) at index 3. Missing RANfunctionID or wrong
order ⇒ error (`E2AP_if.c:906-952,1008-1019`).
Current e2sim bugs: ns-3-used generator hardcodes RANfunctionID=0
(`encode_e2apv1.cpp:429-433`, called from `oran-interface.cc:269`); the
handler-used generator omits RANfunctionID (`encode_e2apv1.cpp:579-622`, called
from `e2ap_message_handler.cpp:389`) and its not-admitted branch also writes into
the admitted IE (`encode_e2apv1.cpp:475-487` in _success variant). Both need a
`ranFunctionId` parameter.

### RICindication (ns-3 → RIC, initiating, procedureCode 5, criticality ignore)
IEs (ids): RICrequestID (29, echoed — the only IE e2term actually inspects for
routing; sets RMR mtype 12050, meid = RAN name, sub_id = ricInstanceID,
`sctpThread.cpp:2454-2518`), RANfunctionID (5, =2), RICactionID (15, =1),
RICindicationSN (27, incrementing), RICindicationType (28, =report),
RICindicationHeader (25, OCTET STRING = KPM header), RICindicationMessage
(26, OCTET STRING = KPM message). RICcallProcessID (20) optional — e2sim sends
dummy "cpid" (`encode_e2apv1.cpp:708-720`); drop it. e2sim's envelope encoder is
otherwise correct (`encode_e2apv1.cpp:634-760`). Indications before E2Setup
completes are ignored by e2term (`sctpThread.cpp:2456-2461`).
xApp decodes envelope via xapp-frame `IndicationMsg`
(`ric-plt-xapp-frame-py/ricxappframe/e2ap/asn1.py:55-141`), then KPM header/msg
with asn1tools APER (`e2sm_kpm_packer.py:127-136`).

KPM payloads the xApp expects for style 5:
- Header: E2SM-KPM-IndicationHeader-Format1 directly (packer decodes Format1,
  not the wrapper SEQUENCE: `e2sm_kpm_packer.py:127-133`) =
  { colletStartTime OCTET STRING(8) NTP timestamp, optional
  fileFormatversion/senderName/senderType/vendorName }
  (ASN `e2sm-kpm-v4.00.asn:397-415`; xApp parses 8-byte NTP,
  `e2sm_kpm_module.py:57-64`). Note: no GlobalKPMnode-ID / NR-CGI in v3 header.
- Message: E2SM-KPM-IndicationMessage { indicationMessage-Format3
  { ueMeasReportList [{ ueID, measReport = Format1 { measData
  [{measRecord [integer|real|noValue...]}], measInfoList, granulPeriod } }] } }
  (ASN `e2sm-kpm-v4.00.asn:418-446`; extractor `e2sm_kpm_module.py:172-203`).
  measRecord order must match measInfoList order; include measInfoList +
  granulPeriod in each measReport (extractor requires measInfoList,
  `e2sm_kpm_module.py:66-94`).

## 2. RAN function definition to advertise

- ranFunctionID: **2** (Python xApp default `e2sm_kpm_module.py:24-28`;
  settable via `set_ran_func_id`). sim-ns3 example's 200
  (`sim-ns3-o-ran-e2/examples/oran-interface-example.cc:145`) will never match.
- ranFunctionRevision: any consistent value (e2sim sends 2); bump on change.
- ranFunctionDefinition OCTET STRING = APER E2SM-KPM-RANfunction-Description
  (ASN `e2sm-kpm-v4.00.asn:452-474`):
  - ranFunction-Name { ranFunction-ShortName "ORAN-E2SM-KPM" (old ns-o-ran used
    "ORAN-WG3-KPM", `sim-ns3-o-ran-e2/model/kpm-function-description.cc:75`),
    ranFunction-E2SM-OID **"1.3.6.1.4.1.53148.1.3.2.2"** (from module OID arc
    `...enterprise(1) oran(53148) e2(1) version3(3) e2sm(2) e2sm-KPMMON-IEs(2)`,
    `e2sm-kpm-v4.00.asn:6-7`; KPM v2 would be `...53148.1.2.2.2` — do not reuse
    the dummy "OID123" at `kpm-function-description.cc:77`),
    ranFunction-Description "KPM Monitor", ranFunction-Instance optional (omit
    or 1; current code passes uninitialized long, `kpm-function-description.cc:83-91`) }
  - ric-EventTriggerStyle-List: [{ type 1, name "Periodic Report", format 1 }]
  - ric-ReportStyle-List: one item per supported style; for style 5:
    { ric-ReportStyle-Type 5, name e.g. "E2 Node Measurement for multiple UEs",
    ric-ActionFormat-Type 5, measInfo-Action-List = all measNames offered
    (RSRP/RSRQ/SINR/CQI/bandwidth names as subscribed), 
    ric-IndicationHeaderFormat-Type 1, ric-IndicationMessageFormat-Type 3 }.
    Note v3 item field names/order differ from e2sim's v1 RIC-ReportStyle-Item
    {type,name,headerFormat,msgFormat} (`ns-o-ran-e2-sim/.../ASN1c/RIC-ReportStyle-Item.h:24-33`)
    vs v3 {type,name,actionFormat,measInfo-Action-List,headerFormat,msgFormat}
    (`e2sm-kpm-v4.00.asn:466-474`) — APER bytes are not interchangeable.
    Also v1 description has extra ric-KPM-Node-List
    (`.../ASN1c/E2SM-KPM-RANfunction-Description.h:27-42`) absent in v3.
  - Advertise only styles actually implemented (1 and 5 recommended); RIC
    platform doesn't validate, but xApps/e2mgr RNIB consumers do.

## 3. Codec path for C++ ns-3 side

Do **not** reuse e2sim's generated KPM types: they are KPM v1 —
ActionDefinition CHOICE has only Format1 (`.../ASN1c/E2SM-KPM-ActionDefinition.h:24-42`)
with cellObjID (`E2SM-KPM-ActionDefinition-Format1.h:24-27`), IndicationMessage
only Format1 with pm-Containers/cellObjectID/list_of_matched_UEs
(`E2SM-KPM-IndicationMessage-Format1.h:28-47`), header Format1 =
{collectionStartTime, id-GlobalE2node-ID} (`E2SM-KPM-IndicationHeader-Format1.h:24-27`),
no UEID/MatchingUEidPerSub/UEMeasurementReport types at all. sim-ns3 builds on
exactly these (`sim-ns3-o-ran-e2/model/kpm-indication.cc:412-478`,
`kpm-function-description.cc:100-144` report style 1 only). kpimon-go's types are
KPM v2 (`ric-app-kpimon-go/e2sm/asn1/kpm2_0.asn:7`, header w/ GlobalKPMnode-ID
`control/e2sm.go:71-80`) — also not decodable by the v3 Python packer
(header/message layouts differ), so don't copy those either.

Recommended: **generate fresh asn1c C types from the srsRAN ASN files**
(`e2sm-v5.00.asn` + `e2sm-kpm-v4.00.asn`, the exact files the xApp compiles with
asn1tools APER, `e2sm_kpm_packer.py:5-9`) with a modern asn1c
(`-gen-PER -fcompound-names` or equivalent), vendored into the ns-3 module /
e2sim as a separate directory. Caveats:
- Symbol collisions with e2sim E2AP types (RANfunction-Name, RIC-Style-Type,
  MeasurementInfoList, CGI/PLMNIdentity, OCTET_STRING runtime): keep generated
  KPM code in its own static lib with prefixed symbols (asn1c `-fprefix`) or
  rename on import; do not merge into e2sim's ASN1c dir. The asn1c runtime
  (asn_application.h etc.) version must match the generator — e2sim's bundled
  runtime is old; use the new runtime for the new lib only, or regenerate
  everything (below) with one asn1c version.
- ASN files use AUTOMATIC TAGS, extensibility `...`, PrintableString size
  constraints, REAL in MeasurementRecordItem — all supported by current asn1c;
  expect to strip/adjust nothing, but verify against asn1tools-encoded golden
  bytes from the Python packer (style-5 action def, Format3 indication) before
  wiring into ns-3. APER aligned is the common denominator
  (asn1tools 'per' = aligned PER here, matching ATS_ALIGNED_BASIC_PER).
- Alternative considered: hand-rolled APER encoder for the 4 needed PDUs
  (RANfunction-Description, EventTrigger decode, ActionDef-Format5 decode,
  Header-Format1 + Indication-Format3 encode). Feasible and dependency-free,
  but brittle vs. extensibility bits; only as fallback if asn1c generation
  fails. Embedding Python/asn1tools in ns-3 is not recommended.

E2AP envelope: keep e2sim encoder, with these changes in
`ns-o-ran-e2-sim/e2sim/src/encoding/encode_e2apv1.cpp` (+ headers/types):
1. Add TransactionID IE to E2SetupRequest (needs type regen or hand-added
   ProtocolIE-Field choice + id 49; cleanest is regenerating e2sim E2AP types
   from an E2AP v2/v3 ASN — kpimon-go has one:
   `ric-app-kpimon-go/e2ap/asn1/*.asn`, module version2 — or e2term's oranE2
   generated set). Same regen fixes E2SetupResponse decode.
2. Subscription response: pass real ranFunctionId (kill hardcoded 0 / omitted
   IE), fix not-admitted list bug, keep IE order 29,5,17[,18].
3. Indication: drop dummy RICcallProcessID; ensure SN increments, actionId and
   requestor/instance echoed from subscription (sim-ns3 already threads these:
   `oran-interface.cc:275-285`).
4. SCTP: `sctp_sendmsg` with PPID 70 (network byte order), stream 0.
5. Decode subscription OCTET STRINGs (event trigger + action def) with new KPM
   codec in sim-ns3 `ProcessRicSubscriptionRequest`
   (`oran-interface.cc:146-285`) instead of ignoring them; store
   {requestorId, instanceId, ranFunctionId, actionId, reportingPeriod,
   granulPeriod, measNames, ueIds} per subscription.

## 4. UEID encoding (style 5)

xApp packer: each UE = `('gNB-DU-UEID', {'gNB-CU-UE-F1AP-ID': <int>})`
(`e2sm_kpm_packer.py:24-28,110-125`), i.e. UEID CHOICE index 1 (gNB-DU-UEID) →
UEID-GNB-DU SEQUENCE { gNB-CU-UE-F1AP-ID INTEGER(0..4294967295), ran-UEID
optional absent } (ASN `e2sm-v5.00.asn:193-202,236-241`). So the "UE id" is just
the integer the scenario assigns (e.g. IMSI/RNTI-derived), ≥2 entries required.
ns-3 must echo the identical UEID choice in indication Format3 ueMeasReportList
items; xApp extractor takes the first value of the UEID dict as the UE key
(`e2sm_kpm_module.py:188-197`), so gNB-DU-UEID/gNB-CU-UE-F1AP-ID round-trips
cleanly. Do not use gNB-UEID (needs AMF-UE-NGAP-ID + GUAMI,
`e2sm-v5.00.asn:204-220`) unless the xApp packer is rewritten too.

## 5. Wireshark / tshark

- Local tshark 4.2.2 (Ubuntu) has the `e2ap` dissector (747 e2ap.* fields,
  incl. `e2ap.TransactionID`, `e2ap.RICindicationHeader/Message`) with E2SM-KPM
  sub-dissection (`e2ap.E2SM_KPM_IndicationMessage_element`,
  `e2ap.ranFunction_E2SM_OID`, eventTrigger-Format1, ...). E2AP support added in
  Wireshark 3.6.0. KPM sub-dissector follows the v3 layout — another reason to
  emit v3 payloads + correct OID; v1 PF-container bytes will show as malformed.
- Binding is by SCTP PPID: with PPID 70 it auto-dissects; with e2sim's current
  PPID 0 use `tshark -d sctp.ppi==70,e2ap -Y e2ap` (decode-as table `sctp.ppi`
  exists in 4.2.2). Port 36421 alone does not trigger E2AP dissection.
- Useful filters: `e2ap.procedureCode==1` (setup), `==8` (subscription),
  `==5` (indication); check `e2ap.ranFunction_E2SM_OID` in setup and
  `_ws.malformed` for APER errors. RMR traffic inside RIC is not E2AP and won't
  dissect as such — capture on the e2term SCTP socket / ns-3 host interface.

## Minimal change list (summary)

e2sim: TransactionID in setup (+E2AP type regen), PPID 70, subscription-response
ranFunctionId + order, drop dummy callProcessID.
sim-ns3: register KPM id 2; new KPM v3 codec (asn1c from srsRAN ASN, prefixed);
RANfunction-Description per §2; decode trigger/action-def; emit header Format1
(8-byte NTP) + indication Format3 per subscribed UE list/measNames.
xApp: no change needed for style 5 if above holds (≥2 UE ids, ids exist in
scenario); optionally `set_ran_func_id` if a different id is chosen.
