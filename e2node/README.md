# libe2node — E2 node codec for OSC Near-RT RIC (m-release)

Minimal E2 node (gNB) client: E2AP v2 envelope + E2SM-KPM v3 report
style 5, for per-UE KPI monitoring from an xApp on the RIC:

`L1M.SS-RSRP.UEID`, `L1M.SS-RSRQ.UEID`, `L1M.SS-SINR.UEID`,
`CARR.WBCQI.UEID`, `RRU.BandwidthDl.UEID`

## Files

| File | Purpose |
|---|---|
| `e2node.h` / `e2node.cc` | `E2Node` class: SCTP connect (PPID 70, stream 0), E2Setup, subscription handling, RICindication; offline PDU builders + `HandlePdu()` for tests/simulator embedding |
| `kpm_aper.h` / `kpm_aper.cc` | Hand-rolled APER codec for the needed E2SM-KPM v3 PDUs |
| `generated-e2ap/` | e2term m-release oranE2 asn1c set (E2AP v2, APER) — compiled into the lib |
| `generated-kpm/` | asn1c 0.9.28 output — **not compiled** (see below) |
| `test_codec.cc` | Offline test: golden vectors, IE order, full setup→subscribe→indicate→delete flow, XER dump |
| `crosscheck_kpm.py` | asn1tools + srsRAN Python packer cross-validation |
| `wireshark_check.py` | Crafts SCTP/PPID-70 pcap from test PDUs, dissects with tshark |
| `Makefile` | `make -j2` → `libe2node.a` + `test_codec` |

## Why generated-kpm/ is not used (UPER vs APER)

`generated-kpm/` was produced by vanilla asn1c 0.9.28 (`-gen-PER`), which
only supports **unaligned** PER. E2SM-KPM payloads on E2 are **aligned**
PER — that is what the xApp's asn1tools `per` codec, Wireshark's
e2sm-kpm dissector and FlexRIC expect. The bytes are not interchangeable
(e.g. EventTriggerDefinition reportingPeriod=1000: APER `0803e7` vs UPER
`0000007ce0`). No APER-capable asn1c (mouse07410 fork) is available in
this environment (no autotools/bison/flex to build it, apt out of
scope), so `kpm_aper.cc` implements the required PDUs directly per
X.691. This also eliminates the symbol collisions between the two
generated sets — only `generated-e2ap/` is linked. KPM encodings are
validated byte-for-byte against asn1tools and decoded by the actual
srsRAN xApp packer (`crosscheck_kpm.py`).

If a mouse07410 asn1c becomes available, regenerating `generated-kpm/`
from `../asn1/e2sm-v5.00.asn` + `e2sm-kpm-v4.00.asn` with `-gen-PER`
(APER) and prefixing its symbols would be a drop-in replacement for
`kpm_aper.cc`; the public API would not change.

## Build & test

```sh
make -j2
./test_codec                                   # 24 checks, offline
PYTHONPATH=/tmp/pylibs python3 crosscheck_kpm.py   # needs asn1tools
python3 wireshark_check.py /tmp/e2ap_test.pcap     # needs tshark
```

Linking an application: `g++ -I<e2node> app.cc -L<e2node> -le2node -lsctp -lm`
(C++17; generated E2AP headers only needed if you include them yourself).

## Usage

```cpp
e2node::Config cfg;
cfg.ricIp = "127.0.0.1";   // e2term
cfg.gnbId = 1;             // 28-bit by default; PLMN 001/01, RAN func 2
e2node::E2Node node(cfg);
node.Connect();            // SCTP + E2SetupRequest
while (running) {
  node.Poll(100);          // setup response, subscription, delete
  if (node.subscriptionActive())
    node.SendKpmIndication(reports);  // filtered to subscribed UEs/names
}
```

The xApp must subscribe with `e2_node_id` = `node.RanName()`
(e.g. `gnb_001_001_00000001` for the defaults — this replicates e2term's
`BuildRunName.h` derivation, quirks included) and `ran_func_id = 2`,
report style 5, at least 2 UE ids.

## Wire behaviour

- E2SetupRequest IEs in order: TransactionID(49), GlobalE2node-ID(3,
  gNB choice, BCD PLMN, gNB-ID BIT STRING 22–32 bit), RANfunctionsAdded
  (10) with KPM RANfunction-Description (shortName `ORAN-E2SM-KPM`, OID
  `1.3.6.1.4.1.53148.1.3.2.2`, event-trigger style 1/format 1, report
  style 5: action format 5, header format 1, message format 3,
  measInfo-Action-List = the 5 KPI names).
- RICsubscriptionRequest: decodes KPM EventTrigger Format1
  (reportingPeriod) and ActionDefinition Format5 (matchingUEidList
  gNB-DU-UEID ids, measInfoList names, granulPeriod; Format1 also
  accepted). Replies RICsubscriptionResponse IEs 29/5/17 in exact order,
  RICrequestID and actionId echoed. First report action only; single
  active subscription (a new one replaces the old).
- RICindication IEs 29/5/15/27/28/25/26, SN increments mod 65536.
  Header = KPM IndicationHeader-Format1 directly (8-byte NTP
  colletStartTime) as the srsRAN packer decodes it — note these bytes
  also parse as the wrapper SEQUENCE in Wireshark, since both encodings
  coincide here. Message = IndicationMessage Format3, per-UE
  measReport with measData (REAL values, NaN → noValue), measInfoList
  and granulPeriod.
- RICsubscriptionDeleteRequest: replies success (IEs 29/5), drops the
  subscription. ErrorIndication and unknown procedures: logged, ignored.

## Known deviations / limitations

- Report style 1 is **not** advertised (only style 5, which is fully
  implemented); a style-1/Format1 subscription is still accepted and
  answered with Format3 indications.
- `E2nodeComponentConfigAddition` (IE 50) is omitted from E2SetupRequest
  although the E2AP v2 ASN marks it mandatory; monolithic gNB, per
  `../notes/e2ap-kpm.md`. If e2mgr rejects setup, this is the first
  thing to revisit.
- KPM decode supports measName (not measID), gNB-DU-UEID (not other UEID
  choices), and MeasurementLabel `noLabel` only — matching what the
  srsRAN packer emits. Unsupported variants fail decode with a log line
  rather than being silently misparsed.
- tshark 4.2.2 has a dissector bug (`epan/asn1.c` assertion) on short
  REAL values in indications; the encoding is asn1tools-valid.
  `wireshark_check.py` treats that specific assertion as a warning.
- SCTP uses the standard libsctp API; on hosts without kernel SCTP an
  external shim (see `../sctp-shim/`) must provide it.

## IE50 (2026-12-24)

E2 Setup includes E2nodeComponentConfigAddition (IE 50, item 51, NG component, amf-name "amf"); m-release e2mgr rejects setup without it. Socket is set nonblocking after connect so Poll() drain terminates.
