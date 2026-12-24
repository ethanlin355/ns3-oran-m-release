// Offline codec test for libe2node: builds E2Setup / subscription /
// indication PDUs without a socket, APER-decodes them back, checks IE
// order and subscription state, and compares KPM payload bytes against
// golden vectors produced by asn1tools (APER, 'per') from the same ASN
// files the srsRAN Python xApp uses (e2sm-v5.00.asn + e2sm-kpm-v4.00.asn).
// See crosscheck_kpm.py to regenerate / re-verify the goldens.

#include <cmath>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include "e2node.h"

extern "C" {
#include "E2AP-PDU.h"
#include "InitiatingMessage.h"
#include "ProtocolIE-Field.h"
}

static int failures = 0;
#define CHECK(cond, msg)                                        \
  do {                                                          \
    if (cond) {                                                 \
      std::cout << "  ok: " << msg << "\n";                     \
    } else {                                                    \
      std::cout << "  FAIL: " << msg << "\n";                   \
      ++failures;                                               \
    }                                                           \
  } while (0)

static std::string Hex(const std::vector<uint8_t> &v) {
  std::string s;
  char b[4];
  for (uint8_t x : v) {
    snprintf(b, sizeof(b), "%02x", x);
    s += b;
  }
  return s;
}

static bool IeOrder(const std::vector<uint8_t> &pdu,
                    std::vector<long> expected, long procedure) {
  e2node::E2apPduInfo info;
  std::string err;
  if (!e2node::InspectE2apPdu(pdu, info, &err)) return false;
  return info.procedureCode == procedure && info.ieIds == expected;
}

int main() {
  using namespace e2node;
  const auto &names = kpm::KpiMeasNames();

  std::cout << "== KPM APER golden vectors (asn1tools 'per') ==\n";
  // Goldens generated 2026-12-23 with asn1tools 0.169.0; see
  // crosscheck_kpm.py for the exact inputs.
  CHECK(Hex(kpm::EncodeEventTriggerDefinition(1000)) == "0803e7",
        "EventTriggerDefinition Format1 reportingPeriod=1000");
  CHECK(Hex(kpm::EncodeActionDefinitionFormat5({1, 2}, names, 1000)) ==
            "00010581808000000008000108000200000400f04c314d2e53532d52535250"
            "2e554549440120000000f04c314d2e53532d525352512e554549440120000000"
            "f04c314d2e53532d53494e522e554549440120000000e0434152522e57424351"
            "492e554549440120000001305252552e42616e647769647468446c2e55454944"
            "012000004003e7",
        "ActionDefinition style5/Format5 ues={1,2} granul=1000");
  CHECK(Hex(kpm::EncodeRanFunctionDescription(names)) ==
            "60304f52414e2d4532534d2d4b504d000018312e332e362e312e342e312e3533"
            "3134382e312e332e322e3205004b504d204d6f6e69746f720001010700506572"
            "696f646963205265706f7274010100010511804532204e6f6465204d65617375"
            "72656d656e7420666f72206d756c7469706c65205545730105000401e04c314d"
            "2e53532d525352502e5545494401e04c314d2e53532d525352512e5545494401"
            "e04c314d2e53532d53494e522e5545494401c0434152522e57424351492e5545"
            "494402605252552e42616e647769647468446c2e5545494401010103",
        "RANfunction-Description style5, 5 meas names");
  std::array<uint8_t, 8> ntp = {0xe9, 0x3c, 0x2a, 0, 0, 0, 0, 0};
  CHECK(Hex(kpm::EncodeIndicationHeaderFormat1(ntp)) ==
            "00e93c2a0000000000",
        "IndicationHeader Format1 NTP timestamp");
  std::vector<kpm::UeReport> reports = {
      {1, {-85.5, -11.0, 12.25, 15.0, 100.0}},
      {2, {-92.25, -14.5, 3.5, 9.0, 100.0}}};
  auto indMsg = kpm::EncodeIndicationMessageFormat3(reports, names, 1000);
  CHECK(Hex(indMsg) ==
            "4000813300000108000160000000052004c0ff00ab2003c0000b200380fe3120"
            "0380000f2003800219000400f04c314d2e53532d525352502e55454944012000"
            "0000f04c314d2e53532d525352512e554549440120000000f04c314d2e53532d"
            "53494e522e554549440120000000e0434152522e57424351492e554549440120"
            "000001305252552e42616e647769647468446c2e55454944012000004003e708"
            "000260000000052004c0fe01712003c0ff1d200380ff07200380000920038002"
            "19000400f04c314d2e53532d525352502e554549440120000000f04c314d2e53"
            "532d525352512e554549440120000000f04c314d2e53532d53494e522e554549"
            "440120000000e0434152522e57424351492e554549440120000001305252552e"
            "42616e647769647468446c2e55454944012000004003e7"
            ,
        "IndicationMessage Format3 two UEs, REAL values");

  // Machine-readable payload dumps for crosscheck_kpm.py (asn1tools).
  std::cout << "KPM trigger hex=" << Hex(kpm::EncodeEventTriggerDefinition(1000))
            << "\n";
  std::cout << "KPM action5 hex="
            << Hex(kpm::EncodeActionDefinitionFormat5({1, 2}, names, 1000))
            << "\n";
  std::cout << "KPM ranfuncdesc hex="
            << Hex(kpm::EncodeRanFunctionDescription(names)) << "\n";
  std::cout << "KPM header hex=" << Hex(kpm::EncodeIndicationHeaderFormat1(ntp))
            << "\n";
  std::cout << "KPM message hex=" << Hex(indMsg) << "\n";

  std::cout << "== KPM decode round-trip ==\n";
  long period = 0;
  std::string err;
  CHECK(kpm::DecodeEventTriggerDefinition(
            kpm::EncodeEventTriggerDefinition(1000), period, &err) &&
            period == 1000,
        "trigger decode reportingPeriod=1000");
  kpm::SubscriptionInfo info;
  CHECK(kpm::DecodeActionDefinition(
            kpm::EncodeActionDefinitionFormat5({1, 2}, names, 1000), info,
            &err) &&
            info.styleType == 5 && info.ueIds == std::vector<int>({1, 2}) &&
            info.measNames == names && info.granulPeriodMs == 1000,
        "action definition decode style/ues/names/granul");
  std::vector<kpm::UeReport> decoded;
  std::vector<std::string> decodedNames;
  long granul = 0;
  bool ok = kpm::DecodeIndicationMessageFormat3(indMsg, decoded,
                                                decodedNames, granul, &err);
  CHECK(ok && decoded.size() == 2 && decoded[0].ueId == 1 &&
            decoded[1].ueId == 2 && decodedNames == names && granul == 1000 &&
            std::fabs(decoded[0].values[0] - (-85.5)) < 1e-9 &&
            std::fabs(decoded[0].values[2] - 12.25) < 1e-9 &&
            std::fabs(decoded[1].values[4] - 100.0) < 1e-9,
        "indication message decode values");

  std::cout << "== E2AP offline flow ==\n";
  Config cfg;
  cfg.ricIp = "127.0.0.1";
  cfg.gnbId = 1;
  E2Node node(cfg);
  std::cout << "  ranName=" << node.RanName() << "\n";
  CHECK(node.RanName() == "gnb_001_001_00000001", "e2term RAN name/meid");

  auto setup = node.BuildE2SetupRequestPdu();
  std::cout << "  E2SetupRequest hex=" << Hex(setup) << "\n";
  CHECK(IeOrder(setup, {49, 3, 10, 50}, 1),
        "E2SetupRequest IEs 49,3,10,50 procedure 1");

  std::vector<uint8_t> response;
  CHECK(node.HandlePdu(BuildE2SetupResponsePdu(cfg.transactionId, 2),
                       &response) &&
            node.setupComplete(),
        "E2SetupResponse sets setupComplete");

  auto subReq = BuildRicSubscriptionRequestPdu(7, 42, 2, 1, 1000, {1, 2},
                                               names, 1000);
  std::cout << "  RICsubscriptionRequest hex=" << Hex(subReq) << "\n";
  CHECK(IeOrder(subReq, {29, 5, 30}, 8), "subscription request IEs 29,5,30");
  CHECK(node.HandlePdu(subReq, &response), "subscription request handled");
  CHECK(node.subscriptionActive() && node.reportingPeriodMs() == 1000 &&
            node.granulPeriodMs() == 1000 &&
            node.subscribedUeIds() == std::vector<int>({1, 2}) &&
            node.subscribedMeasNames() == names,
        "subscription state getters");
  std::cout << "  RICsubscriptionResponse hex=" << Hex(response) << "\n";
  CHECK(IeOrder(response, {29, 5, 17}, 8),
        "subscription response IEs 29,5,17 procedure 8");

  std::vector<UeKpiReport> kpi = {
      {1, {{"L1M.SS-RSRP.UEID", -85.5},
           {"L1M.SS-RSRQ.UEID", -11.0},
           {"L1M.SS-SINR.UEID", 12.25},
           {"CARR.WBCQI.UEID", 15.0},
           {"RRU.BandwidthDl.UEID", 100.0}}},
      {2, {{"L1M.SS-RSRP.UEID", -92.25},
           {"L1M.SS-RSRQ.UEID", -14.5},
           {"L1M.SS-SINR.UEID", 3.5},
           {"CARR.WBCQI.UEID", 9.0},
           {"RRU.BandwidthDl.UEID", 100.0}}},
      {99, {{"L1M.SS-RSRP.UEID", -70.0}}}};  // not subscribed: filtered out
  std::vector<uint8_t> indication;
  CHECK(node.BuildIndicationPdu(kpi, indication, &ntp),
        "indication PDU built");
  std::cout << "  RICindication hex=" << Hex(indication) << "\n";
  CHECK(IeOrder(indication, {29, 5, 15, 27, 28, 25, 26}, 5),
        "indication IEs 29,5,15,27,28,25,26 procedure 5");

  // Extract SN + KPM header/message octet strings via generated types.
  {
    E2AP_PDU_t *pdu = nullptr;
    auto rval = asn_decode(nullptr, ATS_ALIGNED_BASIC_PER, &asn_DEF_E2AP_PDU,
                           reinterpret_cast<void **>(&pdu), indication.data(),
                           indication.size());
    bool extracted = rval.code == RC_OK && pdu &&
                     pdu->present == E2AP_PDU_PR_initiatingMessage;
    long sn = -1, reqor = -1, inst = -1;
    std::vector<uint8_t> hdr, msg;
    if (extracted) {
      auto &ies =
          pdu->choice.initiatingMessage->value.choice.RICindication
              .protocolIEs;
      for (int i = 0; i < ies.list.count; ++i) {
        auto *ie = ies.list.array[i];
        if (ie->id == 27) sn = ie->value.choice.RICindicationSN;
        if (ie->id == 29) {
          reqor = ie->value.choice.RICrequestID.ricRequestorID;
          inst = ie->value.choice.RICrequestID.ricInstanceID;
        }
        if (ie->id == 25)
          hdr.assign(ie->value.choice.RICindicationHeader.buf,
                     ie->value.choice.RICindicationHeader.buf +
                         ie->value.choice.RICindicationHeader.size);
        if (ie->id == 26)
          msg.assign(ie->value.choice.RICindicationMessage.buf,
                     ie->value.choice.RICindicationMessage.buf +
                         ie->value.choice.RICindicationMessage.size);
      }
    }
    CHECK(extracted && sn == 0 && reqor == 7 && inst == 42,
          "indication SN=0, RICrequestID echoed 7/42");
    CHECK(Hex(hdr) == "00e93c2a0000000000", "indication header payload");
    CHECK(msg == indMsg,
          "indication message payload matches golden (UE 99 filtered)");
    if (pdu) ASN_STRUCT_FREE(asn_DEF_E2AP_PDU, pdu);
  }

  std::string xer;
  CHECK(DecodeE2apPduXer(indication, xer, &err), "indication XER decode");
  std::cout << "  RICindication XER:\n" << xer << "\n";

  // SN increments on next indication.
  std::vector<uint8_t> indication2;
  CHECK(node.BuildIndicationPdu(kpi, indication2, &ntp) &&
            indication2 != indication,
        "second indication differs (SN incremented)");

  auto delReq = BuildRicSubscriptionDeleteRequestPdu(7, 42, 2);
  CHECK(node.HandlePdu(delReq, &response) && !node.subscriptionActive(),
        "subscription delete drops subscription");
  CHECK(IeOrder(response, {29, 5}, 9),
        "subscription delete response IEs 29,5 procedure 9");

  // E2SM-RC R003 v03.00: Style2/Action6 slice PRB quota control.
  auto ctrlReq = BuildRicControlRequestPdu(7, 43, 3, 1, 0, 100, 50);
  std::cout << "  RICcontrolRequest hex=" << Hex(ctrlReq) << "\n";
  CHECK(IeOrder(ctrlReq, {29, 5, 22, 23, 21}, 4),
        "control request IEs 29,5,22,23,21 procedure 4");
  CHECK(node.HandlePdu(ctrlReq, &response), "control request handled");
  CHECK(node.lastControl().ueId == 1 && node.lastControl().styleType == 2 &&
            node.lastControl().actionId == 6 &&
            node.lastControl().minPrbRatio == 0 &&
            node.lastControl().maxPrbRatio == 100 &&
            node.lastControl().dedicatedPrbRatio == 50,
        "control ratios decoded 0/100/50");
  CHECK(IeOrder(response, {29, 5, 32}, 4),
        "control acknowledge IEs 29,5,32 procedure 4");
  auto badReq = BuildRicControlRequestPdu(7, 44, 99, 1, 0, 100, 50);
  CHECK(!node.HandlePdu(badReq, &response), "control wrong RAN function rejected");
  CHECK(IeOrder(response, {29, 5, 1}, 4),
        "control failure IEs 29,5,1 procedure 4");

  std::cout << (failures == 0 ? "ALL TESTS PASSED\n" : "TESTS FAILED\n");
  return failures == 0 ? 0 : 1;
}
