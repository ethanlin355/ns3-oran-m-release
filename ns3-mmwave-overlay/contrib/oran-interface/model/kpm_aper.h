// E2SM-KPM (v3, e2sm-kpm-v4.00.asn + e2sm-v5.00.asn) APER codec.
//
// Why hand-rolled: the asn1c-generated code in generated-kpm/ was produced
// by vanilla asn1c 0.9.28, which only supports *unaligned* PER (UPER).
// E2SM-KPM payloads on the E2 interface are *aligned* PER (APER), which is
// what the RIC xApps (asn1tools 'per'), Wireshark's e2sm-kpm dissector and
// FlexRIC expect. UPER bytes do not decode as APER (verified empirically:
// EventTriggerDefinition reportingPeriod=1000 is 0803e7 in APER vs
// 0000007ce0 in UPER). No APER-capable asn1c (mouse07410 fork) is available
// in this environment and apt installs are out of scope, so the small set
// of KPM PDUs this library needs is encoded/decoded here directly per
// ITU-T X.691 aligned PER. Encodings are validated byte-for-byte against
// asn1tools (see test_codec.cc golden vectors and crosscheck_kpm.py).
//
// Supported PDUs:
//   encode: RANfunction-Description, EventTriggerDefinition (Format1),
//           ActionDefinition (Format5), IndicationHeader-Format1,
//           IndicationMessage (Format3)
//   decode: EventTriggerDefinition (Format1),
//           ActionDefinition (Format5 and Format1),
//           IndicationHeader-Format1, IndicationMessage (Format3)
//
// Encode functions throw std::invalid_argument on out-of-range input.
// Decode functions return false and set *err on malformed/unsupported input.

#ifndef E2NODE_KPM_APER_H
#define E2NODE_KPM_APER_H

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace e2node {
namespace kpm {

// The five KPI measurement names advertised/subscribed in this project.
// Exact strings; keep in sync with the xApp subscription.
inline const std::vector<std::string> &KpiMeasNames() {
  static const std::vector<std::string> kNames = {
      "L1M.SS-RSRP.UEID",   // SS-RSRP, dBm
      "L1M.SS-RSRQ.UEID",   // SS-RSRQ, dB
      "L1M.SS-SINR.UEID",   // SS-SINR, dB
      "CARR.WBCQI.UEID",    // wideband CQI
      "RRU.BandwidthDl.UEID"  // DL bandwidth, MHz
  };
  return kNames;
}

struct SubscriptionInfo {
  long styleType = 0;                 // ric-Style-Type (5 expected)
  std::vector<int> ueIds;             // gNB-DU-UEID / gNB-CU-UE-F1AP-ID values
  std::vector<std::string> measNames; // in subscribed order
  long granulPeriodMs = 0;
};

struct UeReport {
  int ueId = 0;
  // One value per measName, same order. NaN encodes as noValue.
  std::vector<double> values;
};

// E2SM-KPM-RANfunction-Description advertising event-trigger style 1 /
// format 1 and report style 5 (action format 5, header format 1,
// indication message format 3) with measNames in measInfo-Action-List.
std::vector<uint8_t> EncodeRanFunctionDescription(
    const std::vector<std::string> &measNames);

// E2SM-KPM-EventTriggerDefinition, Format1. (Encode is for tests /
// simulated RIC; the E2 node itself only decodes this.)
std::vector<uint8_t> EncodeEventTriggerDefinition(long reportingPeriodMs);
bool DecodeEventTriggerDefinition(const std::vector<uint8_t> &bytes,
                                  long &reportingPeriodMs, std::string *err);

// E2SM-KPM-ActionDefinition, style 5 / Format5. (Encode for tests.)
// ueIds must contain at least 2 entries (MatchingUEidPerSubList SIZE(2..)).
std::vector<uint8_t> EncodeActionDefinitionFormat5(
    const std::vector<int> &ueIds, const std::vector<std::string> &measNames,
    long granulPeriodMs);
// Decodes Format5 (style 5) and Format1 (style 1, ueIds left empty).
bool DecodeActionDefinition(const std::vector<uint8_t> &bytes,
                            SubscriptionInfo &out, std::string *err);

// E2SM-KPM-IndicationHeader-Format1 directly (no wrapper SEQUENCE), which
// is what the srsRAN Python xApp packer decodes
// (unpack_indication_header_format1). ntpTimestamp is the 8-byte NTP
// colletStartTime (seconds since 1900 + fraction, big-endian).
std::vector<uint8_t> EncodeIndicationHeaderFormat1(
    const std::array<uint8_t, 8> &ntpTimestamp);
bool DecodeIndicationHeaderFormat1(const std::vector<uint8_t> &bytes,
                                   std::array<uint8_t, 8> &ntpTimestamp,
                                   std::string *err);

// E2SM-KPM-IndicationMessage wrapper with indicationMessage-Format3:
// ueMeasReportList[{ueID gNB-DU-UEID, measReport Format1{measData,
// measInfoList, granulPeriod}}]. All values encoded as REAL.
std::vector<uint8_t> EncodeIndicationMessageFormat3(
    const std::vector<UeReport> &reports,
    const std::vector<std::string> &measNames, long granulPeriodMs);
bool DecodeIndicationMessageFormat3(const std::vector<uint8_t> &bytes,
                                    std::vector<UeReport> &reports,
                                    std::vector<std::string> &measNames,
                                    long &granulPeriodMs, std::string *err);

}  // namespace kpm
}  // namespace e2node

#endif  // E2NODE_KPM_APER_H
