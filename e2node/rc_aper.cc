// E2SM-RC R003 v03.00 APER codec. See rc_aper.h.
#include "rc_aper.h"
#include <cmath>
#include <cstring>
#include <limits>
#include <stdexcept>
namespace e2node {
namespace rc {
namespace {
#include "aper_primitives.inc"

int GetUeId(BitReader &r) {
  int idx; bool ext = GetChoice(r, 7, idx);
  if (ext) { SkipOpenType(r); r.Fail("UEID extension unsupported"); }
  if (idx != 1) r.Fail("only gNB-DU-UEID supported");
  std::vector<bool> bm; bool seqExt = GetExtSeqHeader(r, 1, bm);
  int64_t id = GetConstrained(r, 0, 4294967295);
  if (bm[0]) r.Fail("ran-UEID unsupported");
  if (seqExt) SkipExtensions(r);
  return (int)id;
}
void PutUeId(BitWriter &w, int ueId) {
  PutChoiceRoot(w, 1, 7);
  PutExtSeqHeader(w, {false});
  PutConstrained(w, ueId, 0, 4294967295);
}
// RANParameter-Value CHOICE root: boolean,int,real,bitS,octS,printable (6)
int64_t GetRanValueInt(BitReader &r, bool &isInt) {
  int idx; bool ext = GetChoice(r, 6, idx);
  if (ext) { SkipOpenType(r); r.Fail("RANParameter-Value extension"); }
  isInt = (idx == 1);
  switch (idx) {
    case 0: r.GetBit(); return 0;
    case 1: return GetUnconstrainedInt(r);
    case 2: GetReal(r); return 0;
    case 3: { // BIT STRING extensible size? unconstrained: length bits
      size_t n = GetLength(r); size_t bytes = (n + 7) / 8; r.GetAlignedBytes(bytes); return 0; }
    case 4: { size_t n = GetLength(r); r.GetAlignedBytes(n); return 0; }
    case 5: GetPrintableStringExt(r, 1, 150); return 0;
  }
  r.Fail("RANParameter-Value");
}
void WalkValueType(BitReader &r, long paramId, ControlRequest &out);
void WalkStructure(BitReader &r, ControlRequest &out) {
  std::vector<bool> bm; bool ext = GetExtSeqHeader(r, 1, bm);
  if (bm[0]) {
    size_t n = GetSeqOfSize(r, 1, 65535);
    for (size_t i = 0; i < n; ++i) {
      std::vector<bool> bm2; bool e2 = GetExtSeqHeader(r, 0, bm2);
      long id = (long)GetConstrained(r, 1, 4294967295);
      WalkValueType(r, id, out);
      if (e2) SkipExtensions(r);
    }
  }
  if (ext) SkipExtensions(r);
}
void WalkValueType(BitReader &r, long paramId, ControlRequest &out) {
  int idx; bool ext = GetChoice(r, 4, idx);
  if (ext) { SkipOpenType(r); r.Fail("valueType extension"); }
  std::vector<bool> bm;
  if (idx == 0 || idx == 1) {  // ElementTrue / ElementFalse
    bool e = GetExtSeqHeader(r, idx == 1 ? 1 : 0, bm);
    bool present = (idx == 0) || bm[0];
    if (present) {
      bool isInt; int64_t v = GetRanValueInt(r, isInt);
      if (isInt) {
        if (paramId == 11) out.minPrbRatio = (long)v;
        if (paramId == 12) out.maxPrbRatio = (long)v;
        if (paramId == 13) out.dedicatedPrbRatio = (long)v;
      }
    }
    if (e) SkipExtensions(r);
  } else if (idx == 2) {  // Structure
    bool e = GetExtSeqHeader(r, 0, bm);
    WalkStructure(r, out);
    if (e) SkipExtensions(r);
  } else {  // List
    bool e = GetExtSeqHeader(r, 0, bm);
    // RANParameter-LIST
    std::vector<bool> bm2; bool e2 = GetExtSeqHeader(r, 0, bm2);
    size_t n = GetSeqOfSize(r, 1, 65535);
    for (size_t i = 0; i < n; ++i) WalkStructure(r, out);
    if (e2) SkipExtensions(r);
    if (e) SkipExtensions(r);
  }
}
template <typename F> bool Guard(F &&f, std::string *err) {
  try { f(); return true; } catch (const std::exception &e) { if (err) *err = e.what(); return false; }
}
}  // namespace

std::vector<uint8_t> EncodeRanFunctionDefinition() {
  BitWriter w;
  // E2SM-RC-RANFunctionDefinition: 5 root optionals, only Control present
  PutExtSeqHeader(w, {false, false, false, true, false});
  PutExtSeqHeader(w, {false});  // RANfunction-Name, instance absent
  PutPrintableStringExt(w, "ORAN-E2SM-RC", 1, 150);
  PutPrintableStringExt(w, "1.3.6.1.4.1.53148.1.1.2.3", 1, 1000);
  PutPrintableStringExt(w, "RAN Control", 1, 150);
  // RANFunctionDefinition-Control
  PutExtSeqHeader(w, {});
  PutSeqOfSize(w, 1, 1, 63);
  // Control-Item: actionList present, callProcess absent, outcomeParams absent
  PutExtSeqHeader(w, {true, false, false});
  PutUnconstrainedInt(w, 2);  // RIC-Style-Type
  PutPrintableStringExt(w, "Radio Resource Allocation Control", 1, 150);
  PutSeqOfSize(w, 1, 1, 65535);
  PutExtSeqHeader(w, {false});  // Action-Item, params absent
  PutConstrained(w, 6, 1, 65535);
  PutPrintableStringExt(w, "Slice-level PRB quota", 1, 150);
  PutUnconstrainedInt(w, 1);  // header format
  PutUnconstrainedInt(w, 1);  // message format
  PutUnconstrainedInt(w, 1);  // outcome format
  return w.Finish();
}

bool DecodeControlHeader(const std::vector<uint8_t> &bytes, ControlRequest &out, std::string *err) {
  return Guard([&] {
    BitReader r(bytes);
    std::vector<bool> bm; bool ext = GetExtSeqHeader(r, 0, bm);  // wrapper
    int idx; bool cext = GetChoice(r, 1, idx);  // Format1/2 root in v1.03
    if (cext) { SkipOpenType(r); r.Fail("control header extension format"); }
    if (idx != 0) r.Fail("only ControlHeader-Format1 supported");
    bool e = GetExtSeqHeader(r, 1, bm);
    out.ueId = GetUeId(r);
    out.styleType = (long)GetUnconstrainedInt(r);
    if (r.GetBit()) r.Fail("ControlAction-ID extension");
    out.actionId = (long)GetConstrained(r, 1, 65535);
    if (bm[0]) { if (r.GetBit()) GetNormallySmall(r); }  // decision enum ext
    if (e) SkipExtensions(r);
    if (ext) SkipExtensions(r);
  }, err);
}

bool DecodeControlMessage(const std::vector<uint8_t> &bytes, ControlRequest &out, std::string *err) {
  return Guard([&] {
    BitReader r(bytes);
    std::vector<bool> bm; bool ext = GetExtSeqHeader(r, 0, bm);
    int idx; bool cext = GetChoice(r, 1, idx);
    if (cext) { SkipOpenType(r); r.Fail("control message extension format"); }
    if (idx != 0) r.Fail("only ControlMessage-Format1 supported");
    bool e = GetExtSeqHeader(r, 0, bm);
    size_t n = GetSeqOfSize(r, 0, 65535);
    for (size_t i = 0; i < n; ++i) {
      std::vector<bool> bm2; bool e2 = GetExtSeqHeader(r, 0, bm2);
      long id = (long)GetConstrained(r, 1, 4294967295);
      WalkValueType(r, id, out);
      if (e2) SkipExtensions(r);
    }
    if (e) SkipExtensions(r);
    if (ext) SkipExtensions(r);
  }, err);
}

std::vector<uint8_t> EncodeControlOutcome(long minPrb, long maxPrb, long dedicatedPrb) {
  BitWriter w;
  PutExtSeqHeader(w, {});
  PutChoiceRoot(w, 0, 3);  // outcome Format1/2/3 root
  PutExtSeqHeader(w, {});
  PutSeqOfSize(w, 3, 0, 255);
  long ids[3] = {11, 12, 13}; long vals[3] = {minPrb, maxPrb, dedicatedPrb};
  for (int i = 0; i < 3; ++i) {
    PutExtSeqHeader(w, {});
    PutConstrained(w, ids[i], 1, 4294967295);
    PutChoiceRoot(w, 1, 6);  // valueInt
    PutUnconstrainedInt(w, vals[i]);
  }
  return w.Finish();
}

std::vector<uint8_t> EncodeControlHeader(int ueId, long style, long action) {
  BitWriter w;
  PutExtSeqHeader(w, {});
  PutChoiceRoot(w, 0, 1);
  PutExtSeqHeader(w, {false});
  PutUeId(w, ueId);
  PutUnconstrainedInt(w, style);
  w.PutBit(0); PutConstrained(w, action, 1, 65535);
  return w.Finish();
}

namespace {
void PutElementFalseInt(BitWriter &w, long id, long v) {
  PutExtSeqHeader(w, {});
  PutConstrained(w, id, 1, 4294967295);
  PutChoiceRoot(w, 1, 4);
  PutExtSeqHeader(w, {true});
  PutChoiceRoot(w, 1, 6);
  PutUnconstrainedInt(w, v);
}
void PutElementFalseOctS(BitWriter &w, long id, const std::vector<uint8_t> &v) {
  PutExtSeqHeader(w, {});
  PutConstrained(w, id, 1, 4294967295);
  PutChoiceRoot(w, 1, 4);
  PutExtSeqHeader(w, {true});
  PutChoiceRoot(w, 4, 6);
  PutLength(w, v.size());
  w.PutAlignedBytes(v.data(), v.size());
}
}  // namespace

std::vector<uint8_t> EncodeControlMessage(long minPrb, long maxPrb, long dedicatedPrb) {
  // Style2/Action6 tree IDs 1..13, PLMN 00101, SST 1, SD 1 (as xApp lib).
  BitWriter w;
  PutExtSeqHeader(w, {});
  PutChoiceRoot(w, 0, 1);
  PutExtSeqHeader(w, {});
  PutSeqOfSize(w, 1, 0, 65535);
  // Item ID1 List
  PutExtSeqHeader(w, {}); PutConstrained(w, 1, 1, 4294967295);
  PutChoiceRoot(w, 3, 4); PutExtSeqHeader(w, {});
  PutExtSeqHeader(w, {}); PutSeqOfSize(w, 1, 1, 65535);
  // Structure{ ID2 Structure{...} }
  PutExtSeqHeader(w, {true}); PutSeqOfSize(w, 1, 1, 65535);
  PutExtSeqHeader(w, {}); PutConstrained(w, 2, 1, 4294967295);
  PutChoiceRoot(w, 2, 4); PutExtSeqHeader(w, {});
  PutExtSeqHeader(w, {true}); PutSeqOfSize(w, 4, 1, 65535);
  // ID3 Structure{ ID5 List{ Structure{ID6 Structure{7,8}} } }
  PutExtSeqHeader(w, {}); PutConstrained(w, 3, 1, 4294967295);
  PutChoiceRoot(w, 2, 4); PutExtSeqHeader(w, {});
  PutExtSeqHeader(w, {true}); PutSeqOfSize(w, 1, 1, 65535);
  PutExtSeqHeader(w, {}); PutConstrained(w, 5, 1, 4294967295);
  PutChoiceRoot(w, 3, 4); PutExtSeqHeader(w, {});
  PutExtSeqHeader(w, {}); PutSeqOfSize(w, 1, 1, 65535);
  PutExtSeqHeader(w, {true}); PutSeqOfSize(w, 1, 1, 65535);
  PutExtSeqHeader(w, {}); PutConstrained(w, 6, 1, 4294967295);
  PutChoiceRoot(w, 2, 4); PutExtSeqHeader(w, {});
  PutExtSeqHeader(w, {true}); PutSeqOfSize(w, 2, 1, 65535);
  PutElementFalseOctS(w, 7, {0x00, 0xf1, 0x10});
  PutExtSeqHeader(w, {}); PutConstrained(w, 8, 1, 4294967295);
  PutChoiceRoot(w, 2, 4); PutExtSeqHeader(w, {});
  PutExtSeqHeader(w, {true}); PutSeqOfSize(w, 2, 1, 65535);
  PutElementFalseOctS(w, 9, {0x01});
  PutElementFalseOctS(w, 10, {0x00, 0x00, 0x01});
  PutElementFalseInt(w, 11, minPrb);
  PutElementFalseInt(w, 12, maxPrb);
  PutElementFalseInt(w, 13, dedicatedPrb);
  return w.Finish();
}
}  // namespace rc
}  // namespace e2node
