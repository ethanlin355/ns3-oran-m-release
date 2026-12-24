// E2SM-RC (O-RAN.WG3.E2SM-RC-R003-v03.00, OID 1.3.6.1.4.1.53148.1.1.2.3)
// APER codec: RANFunctionDefinition (Control Style 2 / Action 6),
// ControlHeader-Format1 + ControlMessage-Format1 decode (slice PRB quota
// RAN parameters 11/12/13), ControlOutcome-Format1 encode.
#ifndef E2NODE_RC_APER_H
#define E2NODE_RC_APER_H
#include <cstdint>
#include <string>
#include <vector>
namespace e2node {
namespace rc {
struct ControlRequest {
  int ueId = -1;
  long styleType = 0;
  long actionId = 0;
  long minPrbRatio = -1;
  long maxPrbRatio = -1;
  long dedicatedPrbRatio = -1;
};
std::vector<uint8_t> EncodeRanFunctionDefinition();
bool DecodeControlHeader(const std::vector<uint8_t> &bytes, ControlRequest &out, std::string *err);
bool DecodeControlMessage(const std::vector<uint8_t> &bytes, ControlRequest &out, std::string *err);
std::vector<uint8_t> EncodeControlOutcome(long minPrb, long maxPrb, long dedicatedPrb);
// For tests / simulated RIC:
std::vector<uint8_t> EncodeControlHeader(int ueId, long style, long action);
std::vector<uint8_t> EncodeControlMessage(long minPrb, long maxPrb, long dedicatedPrb);
}  // namespace rc
}  // namespace e2node
#endif
