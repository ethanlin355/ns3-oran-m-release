// libe2node implementation. E2AP envelope: generated-e2ap/ (e2term
// m-release oranE2 asn1c set, APER). KPM payloads: kpm_aper.cc.

#include "e2node.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/sctp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <fcntl.h>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <limits>
#include <set>

extern "C" {
#include "E2AP-PDU.h"
#include "GNB-ID-Choice.h"
#include "GlobalE2node-gNB-ID.h"
#include "GlobalgNB-ID.h"
#include "InitiatingMessage.h"
#include "E2nodeComponentInterfaceNG.h"
#include "ProtocolIE-Field.h"
#include "SuccessfulOutcome.h"
#include "UnsuccessfulOutcome.h"
}

namespace e2node {
namespace {

// E2AP procedure codes / IE ids (constantDefinition.asn, E2AP v2).
constexpr long kProcE2Setup = 1;
constexpr long kProcErrorIndication = 2;
constexpr long kProcRicControl = 4;
constexpr long kProcRicIndication = 5;
constexpr long kProcRicSubscription = 8;
constexpr long kProcRicSubscriptionDelete = 9;

constexpr long kIeCause = 1;
constexpr long kIeGlobalE2nodeId = 3;
constexpr long kIeGlobalRicId = 4;
constexpr long kIeRanFunctionId = 5;
constexpr long kIeRanFunctionItem = 8;
constexpr long kIeRanFunctionsAccepted = 9;
constexpr long kIeRanFunctionsAdded = 10;
constexpr long kIeRicActionAdmittedItem = 14;
constexpr long kIeRicActionId = 15;
constexpr long kIeRicActionsAdmitted = 17;
constexpr long kIeRicActionToBeSetupItem = 19;
constexpr long kIeRicControlAckRequest = 21;
constexpr long kIeRicControlHeader = 22;
constexpr long kIeRicControlMessage = 23;
constexpr long kIeRicControlOutcome = 32;
constexpr long kIeRicIndicationHeader = 25;
constexpr long kIeRicIndicationMessage = 26;
constexpr long kIeRicIndicationSn = 27;
constexpr long kIeRicIndicationType = 28;
constexpr long kIeRicRequestId = 29;
constexpr long kIeRicSubscriptionDetails = 30;
constexpr long kIeTransactionId = 49;
constexpr long kIeE2nodeComponentConfigAddition = 50;
constexpr long kIeE2nodeComponentConfigAdditionItem = 51;

constexpr long kCritReject = 0;
constexpr long kCritIgnore = 1;

void Log(const std::string &msg) { std::cerr << "[e2node] " << msg << "\n"; }

template <typename T>
T *Alloc() {
  return static_cast<T *>(calloc(1, sizeof(T)));
}

bool SetOctetString(OCTET_STRING_t *os, const uint8_t *data, size_t len) {
  return OCTET_STRING_fromBuf(os, reinterpret_cast<const char *>(data),
                              static_cast<int>(len)) == 0;
}
bool SetOctetString(OCTET_STRING_t *os, const std::vector<uint8_t> &v) {
  return SetOctetString(os, v.data(), v.size());
}
bool SetPrintableString(PrintableString_t *ps, const std::string &s) {
  return OCTET_STRING_fromBuf(ps, s.data(), static_cast<int>(s.size())) == 0;
}

std::vector<uint8_t> EncodePdu(E2AP_PDU_t *pdu) {
  auto res = asn_encode_to_new_buffer(nullptr, ATS_ALIGNED_BASIC_PER,
                                      &asn_DEF_E2AP_PDU, pdu);
  ASN_STRUCT_FREE(asn_DEF_E2AP_PDU, pdu);
  if (res.result.encoded < 0 || !res.buffer) {
    Log("E2AP APER encode failed");
    free(res.buffer);
    return {};
  }
  std::vector<uint8_t> out(static_cast<uint8_t *>(res.buffer),
                           static_cast<uint8_t *>(res.buffer) +
                               res.result.encoded);
  free(res.buffer);
  return out;
}

E2AP_PDU_t *DecodePdu(const std::vector<uint8_t> &bytes) {
  E2AP_PDU_t *pdu = nullptr;
  auto rval = asn_decode(nullptr, ATS_ALIGNED_BASIC_PER, &asn_DEF_E2AP_PDU,
                         reinterpret_cast<void **>(&pdu), bytes.data(),
                         bytes.size());
  if (rval.code != RC_OK) {
    Log("E2AP APER decode failed");
    if (pdu) ASN_STRUCT_FREE(asn_DEF_E2AP_PDU, pdu);
    return nullptr;
  }
  return pdu;
}

E2AP_PDU_t *NewInitiating(long procedureCode, long criticality) {
  auto *pdu = Alloc<E2AP_PDU_t>();
  pdu->present = E2AP_PDU_PR_initiatingMessage;
  pdu->choice.initiatingMessage = Alloc<InitiatingMessage_t>();
  pdu->choice.initiatingMessage->procedureCode = procedureCode;
  pdu->choice.initiatingMessage->criticality = criticality;
  return pdu;
}

E2AP_PDU_t *NewSuccessful(long procedureCode, long criticality) {
  auto *pdu = Alloc<E2AP_PDU_t>();
  pdu->present = E2AP_PDU_PR_successfulOutcome;
  pdu->choice.successfulOutcome = Alloc<SuccessfulOutcome_t>();
  pdu->choice.successfulOutcome->procedureCode = procedureCode;
  pdu->choice.successfulOutcome->criticality = criticality;
  return pdu;
}

E2AP_PDU_t *NewUnsuccessful(long procedureCode, long criticality) {
  auto *pdu = Alloc<E2AP_PDU_t>();
  pdu->present = E2AP_PDU_PR_unsuccessfulOutcome;
  pdu->choice.unsuccessfulOutcome = Alloc<UnsuccessfulOutcome_t>();
  pdu->choice.unsuccessfulOutcome->procedureCode = procedureCode;
  pdu->choice.unsuccessfulOutcome->criticality = criticality;
  return pdu;
}

template <typename IEs>
IEs *NewIe(long id, long criticality) {
  auto *ie = Alloc<IEs>();
  ie->id = id;
  ie->criticality = criticality;
  return ie;
}

// PLMN BCD per 3GPP TS 23.003: octet1 MCC2|MCC1, octet2 MNC3|MCC3
// (MNC3=0xF for 2-digit MNC), octet3 MNC2|MNC1.
std::array<uint8_t, 3> PlmnBcd(const Config &cfg) {
  int mcc1 = (cfg.plmnMcc / 100) % 10, mcc2 = (cfg.plmnMcc / 10) % 10,
      mcc3 = cfg.plmnMcc % 10;
  int mnc1, mnc2, mnc3;
  if (cfg.plmnMncDigits == 3) {
    mnc1 = (cfg.plmnMnc / 100) % 10;
    mnc2 = (cfg.plmnMnc / 10) % 10;
    mnc3 = cfg.plmnMnc % 10;
  } else {
    mnc1 = (cfg.plmnMnc / 10) % 10;
    mnc2 = cfg.plmnMnc % 10;
    mnc3 = 0xf;
  }
  return {static_cast<uint8_t>((mcc2 << 4) | mcc1),
          static_cast<uint8_t>((mnc3 << 4) | mcc3),
          static_cast<uint8_t>((mnc2 << 4) | mnc1)};
}

void FillGnbIdBitString(BIT_STRING_t *bs, uint32_t gnbId, int bits) {
  int nbytes = (bits + 7) / 8;
  int shift = nbytes * 8 - bits;
  uint64_t v = static_cast<uint64_t>(gnbId) << shift;
  bs->buf = static_cast<uint8_t *>(calloc(1, nbytes));
  bs->size = nbytes;
  bs->bits_unused = shift;
  for (int i = nbytes - 1; i >= 0; --i) {
    bs->buf[i] = static_cast<uint8_t>(v & 0xff);
    v >>= 8;
  }
}

std::array<uint8_t, 8> NtpNow() {
  auto now = std::chrono::system_clock::now().time_since_epoch();
  int64_t sec = std::chrono::duration_cast<std::chrono::seconds>(now).count();
  int64_t usec =
      std::chrono::duration_cast<std::chrono::microseconds>(now).count() %
      1000000;
  uint32_t ntpSec = static_cast<uint32_t>(sec + 2208988800LL);  // 1900 epoch
  uint32_t frac = static_cast<uint32_t>((usec * 4294967296LL) / 1000000);
  std::array<uint8_t, 8> out;
  for (int i = 0; i < 4; ++i) out[i] = (ntpSec >> (24 - 8 * i)) & 0xff;
  for (int i = 0; i < 4; ++i) out[4 + i] = (frac >> (24 - 8 * i)) & 0xff;
  return out;
}

}  // namespace

E2Node::E2Node(Config cfg) : cfg_(std::move(cfg)) {}
E2Node::~E2Node() { Close(); }

std::string E2Node::RanName() const {
  // Replicates e2term BuildRunName.h (translatePlmnId +
  // translateBitStringToChar) for a monolithic gNB, quirks included, so
  // the xApp can be configured with the exact meid e2term will use.
  auto plmn = PlmnBcd(cfg_);
  int mcc1 = plmn[0] & 0x0f, mcc2 = plmn[0] >> 4, mcc3 = plmn[1] & 0x0f;
  int mnc1 = plmn[1] >> 4, mnc2 = plmn[2] & 0x0f, mnc3 = plmn[2] >> 4;
  char buf[64];
  if (mnc1 != 15)
    snprintf(buf, sizeof(buf), "gnb_%1d%1d%1d_%1d%1d%1d", mcc1, mcc2, mcc3,
             mnc1, mnc2, mnc3);
  else
    snprintf(buf, sizeof(buf), "gnb_%1d%1d%1d_0%1d%1d", mcc1, mcc2, mcc3,
             mnc2, mnc3);
  std::string name = buf;
  name += "_";
  int nbytes = (cfg_.gnbIdBits + 7) / 8;
  int bitsUnused = nbytes * 8 - cfg_.gnbIdBits;
  BIT_STRING_t bs{};
  FillGnbIdBitString(&bs, cfg_.gnbId, cfg_.gnbIdBits);
  for (int i = 0; i < nbytes; ++i) {
    unsigned tmp = ((i == 0 ? 0u : bs.buf[i - 1]) << (8 - bitsUnused)) |
                   (bs.buf[i] >> bitsUnused);
    char hex[4];
    snprintf(hex, sizeof(hex), "%1x%1x", (tmp & 0xf0) >> 4, tmp & 0x0f);
    name += hex;
  }
  free(bs.buf);
  return name;
}

std::vector<uint8_t> E2Node::BuildE2SetupRequestPdu() const {
  if (cfg_.gnbIdBits < 22 || cfg_.gnbIdBits > 32 ||
      (cfg_.gnbIdBits < 32 && cfg_.gnbId >= (1u << cfg_.gnbIdBits))) {
    Log("invalid gnbId/gnbIdBits (need 22..32 bits, value fits)");
    return {};
  }
  auto *pdu = NewInitiating(kProcE2Setup, kCritReject);
  auto &value = pdu->choice.initiatingMessage->value;
  value.present = InitiatingMessage__value_PR_E2setupRequest;
  auto &ies = value.choice.E2setupRequest.protocolIEs;

  // IE order: TransactionID(49), GlobalE2node-ID(3), RANfunctionsAdded(10),
  // E2nodeComponentConfigAddition(50). IE50 is mandatory in E2AP v2 and
  // m-release e2mgr rejects setup without it ("Empty
  // E2nodeComponentConfigAddition-List"), so advertise one NG component.
  auto *ie1 = NewIe<E2setupRequestIEs_t>(kIeTransactionId, kCritReject);
  ie1->value.present = E2setupRequestIEs__value_PR_TransactionID;
  ie1->value.choice.TransactionID = cfg_.transactionId;
  ASN_SEQUENCE_ADD(&ies.list, ie1);

  auto *ie2 = NewIe<E2setupRequestIEs_t>(kIeGlobalE2nodeId, kCritReject);
  ie2->value.present = E2setupRequestIEs__value_PR_GlobalE2node_ID;
  auto &gid = ie2->value.choice.GlobalE2node_ID;
  gid.present = GlobalE2node_ID_PR_gNB;
  gid.choice.gNB = Alloc<GlobalE2node_gNB_ID_t>();
  auto plmn = PlmnBcd(cfg_);
  SetOctetString(&gid.choice.gNB->global_gNB_ID.plmn_id, plmn.data(), 3);
  auto &gnbId = gid.choice.gNB->global_gNB_ID.gnb_id;
  gnbId.present = GNB_ID_Choice_PR_gnb_ID;
  FillGnbIdBitString(&gnbId.choice.gnb_ID, cfg_.gnbId, cfg_.gnbIdBits);
  ASN_SEQUENCE_ADD(&ies.list, ie2);

  auto *ie3 = NewIe<E2setupRequestIEs_t>(kIeRanFunctionsAdded, kCritReject);
  ie3->value.present = E2setupRequestIEs__value_PR_RANfunctions_List;
  auto *item = NewIe<RANfunction_ItemIEs_t>(kIeRanFunctionItem, kCritIgnore);
  item->value.present = RANfunction_ItemIEs__value_PR_RANfunction_Item;
  auto &rf = item->value.choice.RANfunction_Item;
  rf.ranFunctionID = cfg_.ranFunctionId;
  SetOctetString(&rf.ranFunctionDefinition,
                 kpm::EncodeRanFunctionDescription(kpm::KpiMeasNames()));
  rf.ranFunctionRevision = 1;
  SetPrintableString(&rf.ranFunctionOID, "1.3.6.1.4.1.53148.1.3.2.2");
  ASN_SEQUENCE_ADD(&ie3->value.choice.RANfunctions_List.list, item);
  auto *rcItem = NewIe<RANfunction_ItemIEs_t>(kIeRanFunctionItem, kCritIgnore);
  rcItem->value.present = RANfunction_ItemIEs__value_PR_RANfunction_Item;
  auto &rcRf = rcItem->value.choice.RANfunction_Item;
  rcRf.ranFunctionID = cfg_.rcRanFunctionId;
  SetOctetString(&rcRf.ranFunctionDefinition, rc::EncodeRanFunctionDefinition());
  rcRf.ranFunctionRevision = 1;
  SetPrintableString(&rcRf.ranFunctionOID, "1.3.6.1.4.1.53148.1.1.2.3");
  ASN_SEQUENCE_ADD(&ie3->value.choice.RANfunctions_List.list, rcItem);
  ASN_SEQUENCE_ADD(&ies.list, ie3);

  auto *ie4 = NewIe<E2setupRequestIEs_t>(
      kIeE2nodeComponentConfigAddition, kCritReject);
  ie4->value.present =
      E2setupRequestIEs__value_PR_E2nodeComponentConfigAddition_List;
  auto *citem = NewIe<E2nodeComponentConfigAddition_ItemIEs_t>(
      kIeE2nodeComponentConfigAdditionItem, kCritReject);
  citem->value.present =
      E2nodeComponentConfigAddition_ItemIEs__value_PR_E2nodeComponentConfigAddition_Item;
  auto &comp = citem->value.choice.E2nodeComponentConfigAddition_Item;
  comp.e2nodeComponentInterfaceType = E2nodeComponentInterfaceType_ng;
  comp.e2nodeComponentID.present =
      E2nodeComponentID_PR_e2nodeComponentInterfaceTypeNG;
  comp.e2nodeComponentID.choice.e2nodeComponentInterfaceTypeNG =
      Alloc<E2nodeComponentInterfaceNG_t>();
  SetPrintableString(
      &comp.e2nodeComponentID.choice.e2nodeComponentInterfaceTypeNG->amf_name,
      "amf");
  // Request/response parts are opaque octet strings; empty is accepted.
  SetOctetString(&comp.e2nodeComponentConfiguration
                      .e2nodeComponentRequestPart,
                 nullptr, 0);
  ASN_SEQUENCE_ADD(
      &ie4->value.choice.E2nodeComponentConfigAddition_List.list, citem);
  ASN_SEQUENCE_ADD(&ies.list, ie4);

  return EncodePdu(pdu);
}

std::vector<uint8_t> E2Node::BuildSubscriptionResponsePdu(
    long ricRequestorId, long ricInstanceId, long actionId) const {
  auto *pdu = NewSuccessful(kProcRicSubscription, kCritReject);
  auto &value = pdu->choice.successfulOutcome->value;
  value.present = SuccessfulOutcome__value_PR_RICsubscriptionResponse;
  auto &ies = value.choice.RICsubscriptionResponse.protocolIEs;

  // Exact IE order submgr requires: 29, 5, 17.
  auto *ie1 =
      NewIe<RICsubscriptionResponse_IEs_t>(kIeRicRequestId, kCritReject);
  ie1->value.present = RICsubscriptionResponse_IEs__value_PR_RICrequestID;
  ie1->value.choice.RICrequestID.ricRequestorID = ricRequestorId;
  ie1->value.choice.RICrequestID.ricInstanceID = ricInstanceId;
  ASN_SEQUENCE_ADD(&ies.list, ie1);

  auto *ie2 =
      NewIe<RICsubscriptionResponse_IEs_t>(kIeRanFunctionId, kCritReject);
  ie2->value.present = RICsubscriptionResponse_IEs__value_PR_RANfunctionID;
  ie2->value.choice.RANfunctionID = cfg_.ranFunctionId;
  ASN_SEQUENCE_ADD(&ies.list, ie2);

  auto *ie3 =
      NewIe<RICsubscriptionResponse_IEs_t>(kIeRicActionsAdmitted, kCritReject);
  ie3->value.present =
      RICsubscriptionResponse_IEs__value_PR_RICaction_Admitted_List;
  auto *item =
      NewIe<RICaction_Admitted_ItemIEs_t>(kIeRicActionAdmittedItem, kCritIgnore);
  item->value.present = RICaction_Admitted_ItemIEs__value_PR_RICaction_Admitted_Item;
  item->value.choice.RICaction_Admitted_Item.ricActionID = actionId;
  ASN_SEQUENCE_ADD(&ie3->value.choice.RICaction_Admitted_List.list, item);
  ASN_SEQUENCE_ADD(&ies.list, ie3);

  return EncodePdu(pdu);
}

std::vector<uint8_t> E2Node::BuildSubscriptionDeleteResponsePdu(
    long ricRequestorId, long ricInstanceId) const {
  auto *pdu = NewSuccessful(kProcRicSubscriptionDelete, kCritReject);
  auto &value = pdu->choice.successfulOutcome->value;
  value.present = SuccessfulOutcome__value_PR_RICsubscriptionDeleteResponse;
  auto &ies = value.choice.RICsubscriptionDeleteResponse.protocolIEs;

  auto *ie1 = NewIe<RICsubscriptionDeleteResponse_IEs_t>(kIeRicRequestId,
                                                         kCritReject);
  ie1->value.present =
      RICsubscriptionDeleteResponse_IEs__value_PR_RICrequestID;
  ie1->value.choice.RICrequestID.ricRequestorID = ricRequestorId;
  ie1->value.choice.RICrequestID.ricInstanceID = ricInstanceId;
  ASN_SEQUENCE_ADD(&ies.list, ie1);

  auto *ie2 = NewIe<RICsubscriptionDeleteResponse_IEs_t>(kIeRanFunctionId,
                                                         kCritReject);
  ie2->value.present =
      RICsubscriptionDeleteResponse_IEs__value_PR_RANfunctionID;
  ie2->value.choice.RANfunctionID = cfg_.ranFunctionId;
  ASN_SEQUENCE_ADD(&ies.list, ie2);

  return EncodePdu(pdu);
}

bool E2Node::BuildIndicationPdu(const std::vector<UeKpiReport> &reports,
                                std::vector<uint8_t> &out,
                                const std::array<uint8_t, 8> *ntpTimestamp) {
  out.clear();
  if (!sub_.active) {
    Log("BuildIndicationPdu: no active subscription");
    return false;
  }
  std::set<int> wanted(sub_.ueIds.begin(), sub_.ueIds.end());
  std::vector<kpm::UeReport> filtered;
  for (const auto &rep : reports) {
    if (!wanted.empty() && !wanted.count(rep.ueId)) continue;
    kpm::UeReport kr;
    kr.ueId = rep.ueId;
    for (const auto &name : sub_.measNames) {
      auto it = rep.values.find(name);
      kr.values.push_back(it == rep.values.end()
                              ? std::numeric_limits<double>::quiet_NaN()
                              : it->second);
    }
    filtered.push_back(kr);
  }
  if (filtered.empty()) {
    Log("BuildIndicationPdu: no reports for subscribed UE ids");
    return false;
  }
  std::vector<uint8_t> header, message;
  try {
    header = kpm::EncodeIndicationHeaderFormat1(
        ntpTimestamp ? *ntpTimestamp : NtpNow());
    message = kpm::EncodeIndicationMessageFormat3(filtered, sub_.measNames,
                                                  sub_.granulPeriodMs);
  } catch (const std::exception &e) {
    Log(std::string("KPM encode failed: ") + e.what());
    return false;
  }

  auto *pdu = NewInitiating(kProcRicIndication, kCritIgnore);
  auto &value = pdu->choice.initiatingMessage->value;
  value.present = InitiatingMessage__value_PR_RICindication;
  auto &ies = value.choice.RICindication.protocolIEs;

  auto addIe = [&](long id, RICindication_IEs__value_PR present) {
    auto *ie = NewIe<RICindication_IEs_t>(id, kCritReject);
    ie->value.present = present;
    ASN_SEQUENCE_ADD(&ies.list, ie);
    return ie;
  };
  // IE order: 29, 5, 15, 27, 28, 25, 26.
  auto *ieReq = addIe(kIeRicRequestId, RICindication_IEs__value_PR_RICrequestID);
  ieReq->value.choice.RICrequestID.ricRequestorID = sub_.ricRequestorId;
  ieReq->value.choice.RICrequestID.ricInstanceID = sub_.ricInstanceId;
  addIe(kIeRanFunctionId, RICindication_IEs__value_PR_RANfunctionID)
      ->value.choice.RANfunctionID = cfg_.ranFunctionId;
  addIe(kIeRicActionId, RICindication_IEs__value_PR_RICactionID)
      ->value.choice.RICactionID = sub_.actionId;
  addIe(kIeRicIndicationSn, RICindication_IEs__value_PR_RICindicationSN)
      ->value.choice.RICindicationSN = indicationSn_;
  indicationSn_ = (indicationSn_ + 1) % 65536;  // INTEGER(0..65535)
  addIe(kIeRicIndicationType, RICindication_IEs__value_PR_RICindicationType)
      ->value.choice.RICindicationType = RICindicationType_report;
  SetOctetString(
      &addIe(kIeRicIndicationHeader,
             RICindication_IEs__value_PR_RICindicationHeader)
           ->value.choice.RICindicationHeader,
      header);
  SetOctetString(
      &addIe(kIeRicIndicationMessage,
             RICindication_IEs__value_PR_RICindicationMessage)
           ->value.choice.RICindicationMessage,
      message);

  out = EncodePdu(pdu);
  return !out.empty();
}

bool E2Node::HandlePdu(const std::vector<uint8_t> &in,
                       std::vector<uint8_t> *responseOut) {
  if (responseOut) responseOut->clear();
  E2AP_PDU_t *pdu = DecodePdu(in);
  if (!pdu) return false;
  bool handled = true;

  if (pdu->present == E2AP_PDU_PR_successfulOutcome) {
    auto *so = pdu->choice.successfulOutcome;
    if (so->procedureCode == kProcE2Setup) {
      setupComplete_ = true;
      Log("E2SetupResponse received, setup complete (ranName=" + RanName() +
          ")");
    } else {
      Log("ignoring successfulOutcome procedureCode=" +
          std::to_string(so->procedureCode));
    }
  } else if (pdu->present == E2AP_PDU_PR_unsuccessfulOutcome) {
    Log("unsuccessfulOutcome procedureCode=" +
        std::to_string(pdu->choice.unsuccessfulOutcome->procedureCode));
    handled = false;
  } else if (pdu->present == E2AP_PDU_PR_initiatingMessage) {
    auto *im = pdu->choice.initiatingMessage;
    if (im->procedureCode == kProcRicSubscription &&
        im->value.present ==
            InitiatingMessage__value_PR_RICsubscriptionRequest) {
      long reqor = -1, inst = -1, ranFunc = -1, actionId = -1;
      std::vector<uint8_t> trigger, actionDef;
      auto &ies = im->value.choice.RICsubscriptionRequest.protocolIEs;
      for (int i = 0; i < ies.list.count; ++i) {
        auto *ie = ies.list.array[i];
        if (ie->id == kIeRicRequestId &&
            ie->value.present ==
                RICsubscriptionRequest_IEs__value_PR_RICrequestID) {
          reqor = ie->value.choice.RICrequestID.ricRequestorID;
          inst = ie->value.choice.RICrequestID.ricInstanceID;
        } else if (ie->id == kIeRanFunctionId &&
                   ie->value.present ==
                       RICsubscriptionRequest_IEs__value_PR_RANfunctionID) {
          ranFunc = ie->value.choice.RANfunctionID;
        } else if (ie->id == kIeRicSubscriptionDetails &&
                   ie->value.present ==
                       RICsubscriptionRequest_IEs__value_PR_RICsubscriptionDetails) {
          auto &det = ie->value.choice.RICsubscriptionDetails;
          trigger.assign(det.ricEventTriggerDefinition.buf,
                         det.ricEventTriggerDefinition.buf +
                             det.ricEventTriggerDefinition.size);
          auto &actions = det.ricAction_ToBeSetup_List;
          for (int a = 0; a < actions.list.count; ++a) {
            auto *item = reinterpret_cast<RICaction_ToBeSetup_ItemIEs_t *>(
                actions.list.array[a]);
            if (item->value.present !=
                RICaction_ToBeSetup_ItemIEs__value_PR_RICaction_ToBeSetup_Item)
              continue;
            auto &act = item->value.choice.RICaction_ToBeSetup_Item;
            if (act.ricActionType != RICactionType_report) continue;
            actionId = act.ricActionID;
            if (act.ricActionDefinition)
              actionDef.assign(act.ricActionDefinition->buf,
                               act.ricActionDefinition->buf +
                                   act.ricActionDefinition->size);
            break;  // admit first report action only
          }
        }
      }
      long reportingPeriod = 0;
      kpm::SubscriptionInfo info;
      std::string err;
      if (ranFunc != cfg_.ranFunctionId) {
        Log("subscription for RANfunctionID=" + std::to_string(ranFunc) +
            " ignored (ours is " + std::to_string(cfg_.ranFunctionId) + ")");
        handled = false;
      } else if (!kpm::DecodeEventTriggerDefinition(trigger, reportingPeriod,
                                                    &err) ||
                 !kpm::DecodeActionDefinition(actionDef, info, &err)) {
        Log("subscription KPM decode failed: " + err);
        handled = false;
      } else {
        sub_.active = true;
        sub_.ricRequestorId = reqor;
        sub_.ricInstanceId = inst;
        sub_.ranFunctionId = ranFunc;
        sub_.actionId = actionId;
        sub_.reportingPeriodMs = reportingPeriod;
        sub_.granulPeriodMs = info.granulPeriodMs;
        sub_.ueIds = info.ueIds;
        sub_.measNames = info.measNames;
        indicationSn_ = 0;
        Log("subscription active: requestor=" + std::to_string(reqor) +
            " instance=" + std::to_string(inst) +
            " action=" + std::to_string(actionId) + " style=" +
            std::to_string(info.styleType) + " reportingPeriodMs=" +
            std::to_string(reportingPeriod) + " granulPeriodMs=" +
            std::to_string(info.granulPeriodMs) + " ues=" +
            std::to_string(info.ueIds.size()) + " meas=" +
            std::to_string(info.measNames.size()));
        if (responseOut)
          *responseOut = BuildSubscriptionResponsePdu(reqor, inst, actionId);
      }
    } else if (im->procedureCode == kProcRicSubscriptionDelete &&
               im->value.present ==
                   InitiatingMessage__value_PR_RICsubscriptionDeleteRequest) {
      long reqor = -1, inst = -1;
      auto &ies = im->value.choice.RICsubscriptionDeleteRequest.protocolIEs;
      for (int i = 0; i < ies.list.count; ++i) {
        auto *ie = ies.list.array[i];
        if (ie->id == kIeRicRequestId &&
            ie->value.present ==
                RICsubscriptionDeleteRequest_IEs__value_PR_RICrequestID) {
          reqor = ie->value.choice.RICrequestID.ricRequestorID;
          inst = ie->value.choice.RICrequestID.ricInstanceID;
        }
      }
      Log("subscription delete requestor=" + std::to_string(reqor) +
          " instance=" + std::to_string(inst));
      sub_ = Subscription{};
      if (responseOut)
        *responseOut = BuildSubscriptionDeleteResponsePdu(reqor, inst);
    } else if (im->procedureCode == kProcRicControl &&
               im->value.present ==
                   InitiatingMessage__value_PR_RICcontrolRequest) {
      long reqor = -1, inst = -1, ranFunc = -1, ackReq = 0;
      std::vector<uint8_t> header, message;
      auto &ies = im->value.choice.RICcontrolRequest.protocolIEs;
      for (int i = 0; i < ies.list.count; ++i) {
        auto *ie = ies.list.array[i];
        if (ie->id == kIeRicRequestId &&
            ie->value.present == RICcontrolRequest_IEs__value_PR_RICrequestID) {
          reqor = ie->value.choice.RICrequestID.ricRequestorID;
          inst = ie->value.choice.RICrequestID.ricInstanceID;
        } else if (ie->id == kIeRanFunctionId &&
                   ie->value.present == RICcontrolRequest_IEs__value_PR_RANfunctionID) {
          ranFunc = ie->value.choice.RANfunctionID;
        } else if (ie->id == kIeRicControlHeader &&
                   ie->value.present == RICcontrolRequest_IEs__value_PR_RICcontrolHeader) {
          header.assign(ie->value.choice.RICcontrolHeader.buf,
                        ie->value.choice.RICcontrolHeader.buf + ie->value.choice.RICcontrolHeader.size);
        } else if (ie->id == kIeRicControlMessage &&
                   ie->value.present == RICcontrolRequest_IEs__value_PR_RICcontrolMessage) {
          message.assign(ie->value.choice.RICcontrolMessage.buf,
                         ie->value.choice.RICcontrolMessage.buf + ie->value.choice.RICcontrolMessage.size);
        } else if (ie->id == kIeRicControlAckRequest &&
                   ie->value.present == RICcontrolRequest_IEs__value_PR_RICcontrolAckRequest) {
          ackReq = ie->value.choice.RICcontrolAckRequest;
        }
      }
      rc::ControlRequest ctrl;
      std::string err;
      bool ok = ranFunc == cfg_.rcRanFunctionId &&
                rc::DecodeControlHeader(header, ctrl, &err) &&
                rc::DecodeControlMessage(message, ctrl, &err) &&
                ctrl.styleType == 2 && ctrl.actionId == 6 &&
                ctrl.minPrbRatio >= 0 && ctrl.maxPrbRatio >= ctrl.minPrbRatio &&
                ctrl.dedicatedPrbRatio >= 0 && ctrl.dedicatedPrbRatio <= 100;
      if (ok && cfg_.onControl) ok = cfg_.onControl(ctrl, &err);
      if (ok) {
        lastControl_ = ctrl;
        Log("RIC control applied: ue=" + std::to_string(ctrl.ueId) +
            " style=2 action=6 min/max/dedicated PRB=" +
            std::to_string(ctrl.minPrbRatio) + "/" +
            std::to_string(ctrl.maxPrbRatio) + "/" +
            std::to_string(ctrl.dedicatedPrbRatio));
      } else {
        Log("RIC control rejected: ranFunc=" + std::to_string(ranFunc) + " " + err);
        handled = false;
      }
      if (ackReq == RICcontrolAckRequest_ack && responseOut) {
        if (ok) {
          auto *rpdu = NewSuccessful(kProcRicControl, kCritReject);
          auto &rv = rpdu->choice.successfulOutcome->value;
          rv.present = SuccessfulOutcome__value_PR_RICcontrolAcknowledge;
          auto &ries = rv.choice.RICcontrolAcknowledge.protocolIEs;
          auto *a1 = NewIe<RICcontrolAcknowledge_IEs_t>(kIeRicRequestId, kCritReject);
          a1->value.present = RICcontrolAcknowledge_IEs__value_PR_RICrequestID;
          a1->value.choice.RICrequestID.ricRequestorID = reqor;
          a1->value.choice.RICrequestID.ricInstanceID = inst;
          ASN_SEQUENCE_ADD(&ries.list, a1);
          auto *a2 = NewIe<RICcontrolAcknowledge_IEs_t>(kIeRanFunctionId, kCritReject);
          a2->value.present = RICcontrolAcknowledge_IEs__value_PR_RANfunctionID;
          a2->value.choice.RANfunctionID = ranFunc;
          ASN_SEQUENCE_ADD(&ries.list, a2);
          auto *a3 = NewIe<RICcontrolAcknowledge_IEs_t>(kIeRicControlOutcome, kCritReject);
          a3->value.present = RICcontrolAcknowledge_IEs__value_PR_RICcontrolOutcome;
          SetOctetString(&a3->value.choice.RICcontrolOutcome,
                         rc::EncodeControlOutcome(ctrl.minPrbRatio, ctrl.maxPrbRatio, ctrl.dedicatedPrbRatio));
          ASN_SEQUENCE_ADD(&ries.list, a3);
          *responseOut = EncodePdu(rpdu);
        } else {
          auto *rpdu = NewUnsuccessful(kProcRicControl, kCritReject);
          auto &rv = rpdu->choice.unsuccessfulOutcome->value;
          rv.present = UnsuccessfulOutcome__value_PR_RICcontrolFailure;
          auto &ries = rv.choice.RICcontrolFailure.protocolIEs;
          auto *a1 = NewIe<RICcontrolFailure_IEs_t>(kIeRicRequestId, kCritReject);
          a1->value.present = RICcontrolFailure_IEs__value_PR_RICrequestID;
          a1->value.choice.RICrequestID.ricRequestorID = reqor;
          a1->value.choice.RICrequestID.ricInstanceID = inst;
          ASN_SEQUENCE_ADD(&ries.list, a1);
          auto *a2 = NewIe<RICcontrolFailure_IEs_t>(kIeRanFunctionId, kCritReject);
          a2->value.present = RICcontrolFailure_IEs__value_PR_RANfunctionID;
          a2->value.choice.RANfunctionID = ranFunc;
          ASN_SEQUENCE_ADD(&ries.list, a2);
          auto *a3 = NewIe<RICcontrolFailure_IEs_t>(kIeCause, kCritIgnore);
          a3->value.present = RICcontrolFailure_IEs__value_PR_Cause;
          a3->value.choice.Cause.present = Cause_PR_ricService;
          a3->value.choice.Cause.choice.ricService = CauseRICservice_ran_function_not_supported;
          ASN_SEQUENCE_ADD(&ries.list, a3);
          *responseOut = EncodePdu(rpdu);
        }
      }
    } else if (im->procedureCode == kProcErrorIndication) {
      Log("ErrorIndication received");
      handled = false;
    } else {
      Log("ignoring initiatingMessage procedureCode=" +
          std::to_string(im->procedureCode));
      handled = false;
    }
  } else {
    Log("ignoring empty E2AP PDU");
    handled = false;
  }

  ASN_STRUCT_FREE(asn_DEF_E2AP_PDU, pdu);
  return handled;
}

bool E2Node::SendPdu(const std::vector<uint8_t> &pdu) {
  if (sock_ < 0 || pdu.empty()) return false;
  // E2AP SCTP PPID 70, stream 0.
  int rc = sctp_sendmsg(sock_, pdu.data(), pdu.size(), nullptr, 0,
                        htonl(70), 0, 0, 0, 0);
  if (rc < 0) {
    Log(std::string("sctp_sendmsg failed: ") + strerror(errno));
    return false;
  }
  return true;
}

bool E2Node::Connect() {
  if (sock_ >= 0) return true;
  sock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);
  if (sock_ < 0) {
    Log(std::string("SCTP socket failed: ") + strerror(errno));
    return false;
  }
  if (!cfg_.localIp.empty()) {
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_port = 0;
    if (inet_pton(AF_INET, cfg_.localIp.c_str(), &local.sin_addr) != 1 ||
        bind(sock_, reinterpret_cast<sockaddr *>(&local), sizeof(local)) < 0) {
      Log(std::string("bind failed: ") + strerror(errno));
      Close();
      return false;
    }
  }
  sockaddr_in ric{};
  ric.sin_family = AF_INET;
  ric.sin_port = htons(cfg_.ricPort);
  if (inet_pton(AF_INET, cfg_.ricIp.c_str(), &ric.sin_addr) != 1) {
    Log("invalid ricIp: " + cfg_.ricIp);
    Close();
    return false;
  }
  if (connect(sock_, reinterpret_cast<sockaddr *>(&ric), sizeof(ric)) < 0) {
    Log(std::string("SCTP connect failed: ") + strerror(errno));
    Close();
    return false;
  }
  Log("SCTP connected to " + cfg_.ricIp + ":" +
      std::to_string(cfg_.ricPort) + ", sending E2SetupRequest (ranName=" +
      RanName() + ")");
  if (!SendPdu(BuildE2SetupRequestPdu())) {
    Close();
    return false;
  }
  // Poll() drains with sctp_recvmsg until EAGAIN; the socket must be
  // nonblocking or the drain blocks waiting for the next message.
  int fl = fcntl(sock_, F_GETFL, 0);
  if (fl >= 0) fcntl(sock_, F_SETFL, fl | O_NONBLOCK);
  return true;
}

void E2Node::Close() {
  if (sock_ >= 0) {
    close(sock_);
    sock_ = -1;
  }
  setupComplete_ = false;
}

int E2Node::Poll(int timeoutMs) {
  if (sock_ < 0) return -1;
  pollfd pfd{sock_, POLLIN, 0};
  int rc = poll(&pfd, 1, timeoutMs);
  if (rc < 0) {
    if (errno == EINTR) return 0;
    Log(std::string("poll failed: ") + strerror(errno));
    return -1;
  }
  if (rc == 0) return 0;
  int handled = 0;
  // Drain all currently-available messages without blocking again.
  while (true) {
    uint8_t buf[65536];
    sctp_sndrcvinfo sinfo{};
    int flags = 0;
    ssize_t n = sctp_recvmsg(sock_, buf, sizeof(buf), nullptr, nullptr,
                             &sinfo, &flags);
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      Log(std::string("sctp_recvmsg failed: ") + strerror(errno));
      return handled > 0 ? handled : -1;
    }
    if (n == 0) {
      Log("SCTP association closed by peer");
      Close();
      return handled > 0 ? handled : -1;
    }
    std::vector<uint8_t> in(buf, buf + n), response;
    HandlePdu(in, &response);
    ++handled;
    if (!response.empty()) SendPdu(response);
    pollfd again{sock_, POLLIN, 0};
    if (poll(&again, 1, 0) <= 0) break;
  }
  return handled;
}

bool E2Node::SendKpmIndication(const std::vector<UeKpiReport> &reports) {
  std::vector<uint8_t> pdu;
  if (!BuildIndicationPdu(reports, pdu)) return false;
  return SendPdu(pdu);
}

// ------------------------------------------------- simulated RIC helpers

std::vector<uint8_t> BuildRicSubscriptionRequestPdu(
    long ricRequestorId, long ricInstanceId, long ranFunctionId,
    long actionId, long reportingPeriodMs, const std::vector<int> &ueIds,
    const std::vector<std::string> &measNames, long granulPeriodMs) {
  auto *pdu = NewInitiating(kProcRicSubscription, kCritReject);
  auto &value = pdu->choice.initiatingMessage->value;
  value.present = InitiatingMessage__value_PR_RICsubscriptionRequest;
  auto &ies = value.choice.RICsubscriptionRequest.protocolIEs;

  auto *ie1 = NewIe<RICsubscriptionRequest_IEs_t>(kIeRicRequestId, kCritReject);
  ie1->value.present = RICsubscriptionRequest_IEs__value_PR_RICrequestID;
  ie1->value.choice.RICrequestID.ricRequestorID = ricRequestorId;
  ie1->value.choice.RICrequestID.ricInstanceID = ricInstanceId;
  ASN_SEQUENCE_ADD(&ies.list, ie1);

  auto *ie2 = NewIe<RICsubscriptionRequest_IEs_t>(kIeRanFunctionId, kCritReject);
  ie2->value.present = RICsubscriptionRequest_IEs__value_PR_RANfunctionID;
  ie2->value.choice.RANfunctionID = ranFunctionId;
  ASN_SEQUENCE_ADD(&ies.list, ie2);

  auto *ie3 = NewIe<RICsubscriptionRequest_IEs_t>(kIeRicSubscriptionDetails,
                                                  kCritReject);
  ie3->value.present =
      RICsubscriptionRequest_IEs__value_PR_RICsubscriptionDetails;
  auto &det = ie3->value.choice.RICsubscriptionDetails;
  SetOctetString(&det.ricEventTriggerDefinition,
                 kpm::EncodeEventTriggerDefinition(reportingPeriodMs));
  auto *item = NewIe<RICaction_ToBeSetup_ItemIEs_t>(kIeRicActionToBeSetupItem,
                                                    kCritIgnore);
  item->value.present =
      RICaction_ToBeSetup_ItemIEs__value_PR_RICaction_ToBeSetup_Item;
  auto &act = item->value.choice.RICaction_ToBeSetup_Item;
  act.ricActionID = actionId;
  act.ricActionType = RICactionType_report;
  act.ricActionDefinition = Alloc<RICactionDefinition_t>();
  SetOctetString(act.ricActionDefinition,
                 kpm::EncodeActionDefinitionFormat5(ueIds, measNames,
                                                    granulPeriodMs));
  ASN_SEQUENCE_ADD(&det.ricAction_ToBeSetup_List.list, item);
  ASN_SEQUENCE_ADD(&ies.list, ie3);

  return EncodePdu(pdu);
}

std::vector<uint8_t> BuildRicSubscriptionDeleteRequestPdu(
    long ricRequestorId, long ricInstanceId, long ranFunctionId) {
  auto *pdu = NewInitiating(kProcRicSubscriptionDelete, kCritReject);
  auto &value = pdu->choice.initiatingMessage->value;
  value.present = InitiatingMessage__value_PR_RICsubscriptionDeleteRequest;
  auto &ies = value.choice.RICsubscriptionDeleteRequest.protocolIEs;

  auto *ie1 = NewIe<RICsubscriptionDeleteRequest_IEs_t>(kIeRicRequestId,
                                                        kCritReject);
  ie1->value.present =
      RICsubscriptionDeleteRequest_IEs__value_PR_RICrequestID;
  ie1->value.choice.RICrequestID.ricRequestorID = ricRequestorId;
  ie1->value.choice.RICrequestID.ricInstanceID = ricInstanceId;
  ASN_SEQUENCE_ADD(&ies.list, ie1);

  auto *ie2 = NewIe<RICsubscriptionDeleteRequest_IEs_t>(kIeRanFunctionId,
                                                        kCritReject);
  ie2->value.present =
      RICsubscriptionDeleteRequest_IEs__value_PR_RANfunctionID;
  ie2->value.choice.RANfunctionID = ranFunctionId;
  ASN_SEQUENCE_ADD(&ies.list, ie2);

  return EncodePdu(pdu);
}

std::vector<uint8_t> BuildRicControlRequestPdu(long ricRequestorId,
    long ricInstanceId, long ranFunctionId, int ueId, long minPrb,
    long maxPrb, long dedicatedPrb) {
  auto *pdu = NewInitiating(kProcRicControl, kCritReject);
  auto &value = pdu->choice.initiatingMessage->value;
  value.present = InitiatingMessage__value_PR_RICcontrolRequest;
  auto &ies = value.choice.RICcontrolRequest.protocolIEs;
  auto *ie1 = NewIe<RICcontrolRequest_IEs_t>(kIeRicRequestId, kCritReject);
  ie1->value.present = RICcontrolRequest_IEs__value_PR_RICrequestID;
  ie1->value.choice.RICrequestID.ricRequestorID = ricRequestorId;
  ie1->value.choice.RICrequestID.ricInstanceID = ricInstanceId;
  ASN_SEQUENCE_ADD(&ies.list, ie1);
  auto *ie2 = NewIe<RICcontrolRequest_IEs_t>(kIeRanFunctionId, kCritReject);
  ie2->value.present = RICcontrolRequest_IEs__value_PR_RANfunctionID;
  ie2->value.choice.RANfunctionID = ranFunctionId;
  ASN_SEQUENCE_ADD(&ies.list, ie2);
  auto *ie3 = NewIe<RICcontrolRequest_IEs_t>(kIeRicControlHeader, kCritReject);
  ie3->value.present = RICcontrolRequest_IEs__value_PR_RICcontrolHeader;
  SetOctetString(&ie3->value.choice.RICcontrolHeader, rc::EncodeControlHeader(ueId, 2, 6));
  ASN_SEQUENCE_ADD(&ies.list, ie3);
  auto *ie4 = NewIe<RICcontrolRequest_IEs_t>(kIeRicControlMessage, kCritReject);
  ie4->value.present = RICcontrolRequest_IEs__value_PR_RICcontrolMessage;
  SetOctetString(&ie4->value.choice.RICcontrolMessage, rc::EncodeControlMessage(minPrb, maxPrb, dedicatedPrb));
  ASN_SEQUENCE_ADD(&ies.list, ie4);
  auto *ie5 = NewIe<RICcontrolRequest_IEs_t>(kIeRicControlAckRequest, kCritReject);
  ie5->value.present = RICcontrolRequest_IEs__value_PR_RICcontrolAckRequest;
  ie5->value.choice.RICcontrolAckRequest = RICcontrolAckRequest_ack;
  ASN_SEQUENCE_ADD(&ies.list, ie5);
  return EncodePdu(pdu);
}

std::vector<uint8_t> BuildE2SetupResponsePdu(long transactionId,
                                             long ranFunctionId) {
  auto *pdu = NewSuccessful(kProcE2Setup, kCritReject);
  auto &value = pdu->choice.successfulOutcome->value;
  value.present = SuccessfulOutcome__value_PR_E2setupResponse;
  auto &ies = value.choice.E2setupResponse.protocolIEs;

  auto *ie1 = NewIe<E2setupResponseIEs_t>(kIeTransactionId, kCritReject);
  ie1->value.present = E2setupResponseIEs__value_PR_TransactionID;
  ie1->value.choice.TransactionID = transactionId;
  ASN_SEQUENCE_ADD(&ies.list, ie1);

  auto *ie2 = NewIe<E2setupResponseIEs_t>(kIeGlobalRicId, kCritReject);
  ie2->value.present = E2setupResponseIEs__value_PR_GlobalRIC_ID;
  Config cfg;
  auto plmn = PlmnBcd(cfg);
  SetOctetString(&ie2->value.choice.GlobalRIC_ID.pLMN_Identity, plmn.data(),
                 3);
  FillGnbIdBitString(&ie2->value.choice.GlobalRIC_ID.ric_ID, 1, 20);
  ASN_SEQUENCE_ADD(&ies.list, ie2);

  auto *ie3 =
      NewIe<E2setupResponseIEs_t>(kIeRanFunctionsAccepted, kCritReject);
  ie3->value.present = E2setupResponseIEs__value_PR_RANfunctionsID_List;
  auto *item = NewIe<RANfunctionID_ItemIEs_t>(6, kCritIgnore);
  item->value.present = RANfunctionID_ItemIEs__value_PR_RANfunctionID_Item;
  item->value.choice.RANfunctionID_Item.ranFunctionID = ranFunctionId;
  item->value.choice.RANfunctionID_Item.ranFunctionRevision = 1;
  ASN_SEQUENCE_ADD(&ie3->value.choice.RANfunctionsID_List.list, item);
  ASN_SEQUENCE_ADD(&ies.list, ie3);

  return EncodePdu(pdu);
}

bool InspectE2apPdu(const std::vector<uint8_t> &bytes, E2apPduInfo &info,
                    std::string *err) {
  E2AP_PDU_t *pdu = DecodePdu(bytes);
  if (!pdu) {
    if (err) *err = "E2AP APER decode failed";
    return false;
  }
  info = E2apPduInfo{};
  // Top-level IE list layout is {A_SEQUENCE_OF(IEs) list} for every
  // procedure body; read ids through a generic view.
  struct GenericIes {
    struct {
      void **array;
      int count;
      int size;
      void (*free)(void *);
    } list;
  };
  auto collect = [&](void *body) {
    auto *g = static_cast<GenericIes *>(body);
    for (int i = 0; i < g->list.count; ++i) {
      auto *ie = static_cast<RICindication_IEs_t *>(g->list.array[i]);
      info.ieIds.push_back(ie->id);
    }
  };
  if (pdu->present == E2AP_PDU_PR_initiatingMessage) {
    info.present = 1;
    info.procedureCode = pdu->choice.initiatingMessage->procedureCode;
    info.criticality = pdu->choice.initiatingMessage->criticality;
    collect(&pdu->choice.initiatingMessage->value.choice);
  } else if (pdu->present == E2AP_PDU_PR_successfulOutcome) {
    info.present = 2;
    info.procedureCode = pdu->choice.successfulOutcome->procedureCode;
    info.criticality = pdu->choice.successfulOutcome->criticality;
    collect(&pdu->choice.successfulOutcome->value.choice);
  } else if (pdu->present == E2AP_PDU_PR_unsuccessfulOutcome) {
    info.present = 3;
    info.procedureCode = pdu->choice.unsuccessfulOutcome->procedureCode;
    info.criticality = pdu->choice.unsuccessfulOutcome->criticality;
    collect(&pdu->choice.unsuccessfulOutcome->value.choice);
  }
  ASN_STRUCT_FREE(asn_DEF_E2AP_PDU, pdu);
  return true;
}

bool DecodeE2apPduXer(const std::vector<uint8_t> &bytes, std::string &xer,
                      std::string *err) {
  E2AP_PDU_t *pdu = DecodePdu(bytes);
  if (!pdu) {
    if (err) *err = "E2AP APER decode failed";
    return false;
  }
  char *buf = nullptr;
  size_t len = 0;
  FILE *mem = open_memstream(&buf, &len);
  xer_fprint(mem, &asn_DEF_E2AP_PDU, pdu);
  fclose(mem);
  xer.assign(buf, len);
  free(buf);
  ASN_STRUCT_FREE(asn_DEF_E2AP_PDU, pdu);
  return true;
}

}  // namespace e2node
