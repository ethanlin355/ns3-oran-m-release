// libe2node: minimal E2 node (gNB) codec + SCTP client for the OSC
// Near-RT RIC (m-release e2term), speaking E2AP R003 v03.00 with E2SM-KPM v3 + E2SM-RC
// RAN function (report style 5) for per-UE KPI monitoring:
//   L1M.SS-RSRP.UEID, L1M.SS-RSRQ.UEID, L1M.SS-SINR.UEID,
//   CARR.WBCQI.UEID, RRU.BandwidthDl.UEID
//
// E2AP envelope uses the asn1c-generated code in generated-e2ap/
// (e2term m-release oranE2 set, APER). KPM payloads use the hand-rolled
// APER codec in kpm_aper.h (generated-kpm/ is UPER-only; see that file).
//
// Typical use:
//   e2node::E2Node node(cfg);
//   node.Connect();                       // SCTP + E2SetupRequest
//   while (...) {
//     node.Poll(100);                     // setup resp / subscription
//     if (node.subscriptionActive())
//       node.SendKpmIndication(reports);  // per reporting period
//   }
//
// Offline PDU builders + HandlePdu() are exposed for tests and for
// embedding in a simulator (e.g. ns-3) that owns its own transport.

#ifndef E2NODE_E2NODE_H
#define E2NODE_E2NODE_H

#include <array>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "kpm_aper.h"
#include "rc_aper.h"
#include <functional>

namespace e2node {

struct Config {
  std::string ricIp;                 // e2term address
  uint16_t ricPort = 36421;          // E2 SCTP port
  std::string localIp;               // bind address, empty = any
  int plmnMcc = 1;                   // MCC as integer, e.g. 1 means "001"
  int plmnMnc = 1;                   // MNC as integer, e.g. 1 means "01"
  int plmnMncDigits = 2;             // 2 or 3 (BCD filler nibble if 2)
  uint32_t gnbId = 1;                // gNB-ID value
  int gnbIdBits = 28;                // gNB-ID BIT STRING length, 22..32
  long ranFunctionId = 2;            // KPM RAN function id (xApp expects 2)
  long rcRanFunctionId = 3;          // E2SM-RC RAN function id (xApp expects 3)
  // Called on RIC Control (Style2/Action6); return false -> Control Failure.
  std::function<bool(const rc::ControlRequest &, std::string *)> onControl;
  long transactionId = 1;            // E2Setup TransactionID
};

struct UeKpiReport {
  int ueId = 0;
  std::map<std::string, double> values;  // measName -> value
};

struct Subscription {
  bool active = false;
  long ricRequestorId = 0;
  long ricInstanceId = 0;
  long ranFunctionId = 0;
  long actionId = 0;
  long reportingPeriodMs = 0;
  long granulPeriodMs = 0;
  std::vector<int> ueIds;
  std::vector<std::string> measNames;  // subscribed order
};

class E2Node {
 public:
  explicit E2Node(Config cfg);
  ~E2Node();
  E2Node(const E2Node &) = delete;
  E2Node &operator=(const E2Node &) = delete;

  // Open SCTP association to e2term (PPID 70, stream 0) and send
  // E2SetupRequest. Returns false on socket/connect/send failure;
  // setupComplete() becomes true once Poll() sees E2SetupResponse.
  bool Connect();
  void Close();
  bool connected() const { return sock_ >= 0; }
  bool setupComplete() const { return setupComplete_; }

  // Wait up to timeoutMs for incoming PDUs, handle all available:
  // E2SetupResponse, RICsubscriptionRequest (stores subscription, replies
  // RICsubscriptionResponse), RICsubscriptionDeleteRequest (replies,
  // drops subscription); anything else is logged and ignored.
  // Returns number of PDUs handled, 0 on timeout, -1 on socket error.
  int Poll(int timeoutMs);

  // Send one RICindication (KPM header Format1 + message Format3) for the
  // active subscription. Reports are filtered to subscribed UE ids;
  // values are emitted in subscribed measName order (missing = noValue).
  bool SendKpmIndication(const std::vector<UeKpiReport> &reports);

  // Subscription state getters.
  bool subscriptionActive() const { return sub_.active; }
  long reportingPeriodMs() const { return sub_.reportingPeriodMs; }
  long granulPeriodMs() const { return sub_.granulPeriodMs; }
  const std::vector<int> &subscribedUeIds() const { return sub_.ueIds; }
  const std::vector<std::string> &subscribedMeasNames() const {
    return sub_.measNames;
  }
  const Subscription &subscription() const { return sub_; }
  const Config &config() const { return cfg_; }

  // RAN name / RMR meid e2term derives from our GlobalE2node-ID, e.g.
  // "gnb_001_001_0000001". The xApp must subscribe with this e2_node_id.
  std::string RanName() const;

  // ---- Offline codec (no socket) ----
  std::vector<uint8_t> BuildE2SetupRequestPdu() const;
  std::vector<uint8_t> BuildSubscriptionResponsePdu(long ricRequestorId,
                                                    long ricInstanceId,
                                                    long actionId) const;
  std::vector<uint8_t> BuildSubscriptionDeleteResponsePdu(
      long ricRequestorId, long ricInstanceId) const;
  // Builds RICindication for the active subscription; increments SN.
  // ntpTimestamp defaults to current time if null.
  bool BuildIndicationPdu(const std::vector<UeKpiReport> &reports,
                          std::vector<uint8_t> &out,
                          const std::array<uint8_t, 8> *ntpTimestamp = nullptr);
  // Process one received E2AP PDU; if a reply is due it is placed in
  // *responseOut (cleared otherwise). Poll() is a thin socket wrapper.
  const rc::ControlRequest &lastControl() const { return lastControl_; }
  bool HandlePdu(const std::vector<uint8_t> &in,
                 std::vector<uint8_t> *responseOut);

 private:
  bool SendPdu(const std::vector<uint8_t> &pdu);
  Config cfg_;
  int sock_ = -1;
  bool setupComplete_ = false;
  Subscription sub_;
  rc::ControlRequest lastControl_;
  long indicationSn_ = 0;
};

// ---- Helpers for tests / simulated RIC ----
std::vector<uint8_t> BuildRicSubscriptionRequestPdu(
    long ricRequestorId, long ricInstanceId, long ranFunctionId,
    long actionId, long reportingPeriodMs, const std::vector<int> &ueIds,
    const std::vector<std::string> &measNames, long granulPeriodMs);
std::vector<uint8_t> BuildRicSubscriptionDeleteRequestPdu(
    long ricRequestorId, long ricInstanceId, long ranFunctionId);
std::vector<uint8_t> BuildRicControlRequestPdu(long ricRequestorId, long ricInstanceId,
    long ranFunctionId, int ueId, long minPrb, long maxPrb, long dedicatedPrb);
std::vector<uint8_t> BuildE2SetupResponsePdu(long transactionId,
                                             long ranFunctionId);

struct E2apPduInfo {
  int present = 0;  // 1=initiating, 2=successfulOutcome, 3=unsuccessful
  long procedureCode = -1;
  long criticality = -1;
  std::vector<long> ieIds;  // top-level protocol IE ids, in order
};
bool InspectE2apPdu(const std::vector<uint8_t> &bytes, E2apPduInfo &info,
                    std::string *err);
bool DecodeE2apPduXer(const std::vector<uint8_t> &bytes, std::string &xer,
                      std::string *err);

}  // namespace e2node

#endif  // E2NODE_E2NODE_H
