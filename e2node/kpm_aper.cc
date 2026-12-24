// Hand-rolled APER (X.691 aligned PER) codec for the E2SM-KPM v3 PDUs
// used by libe2node. See kpm_aper.h for why this exists instead of using
// the UPER-only asn1c output in generated-kpm/.

#include "kpm_aper.h"

#include <cmath>
#include <cstring>
#include <limits>
#include <stdexcept>

namespace e2node {
namespace kpm {
namespace {

// ---------------------------------------------------------------- bit I/O

struct BitWriter {
  std::vector<uint8_t> buf;
  int nbits = 0;  // total bits written

  void PutBit(int b) {
    if (nbits % 8 == 0) buf.push_back(0);
    if (b) buf.back() |= static_cast<uint8_t>(0x80 >> (nbits % 8));
    ++nbits;
  }
  void PutBits(uint64_t v, int n) {
    for (int i = n - 1; i >= 0; --i) PutBit((v >> i) & 1u);
  }
  void Align() {
    while (nbits % 8 != 0) PutBit(0);
  }
  void PutAlignedBytes(const uint8_t *p, size_t n) {
    Align();
    buf.insert(buf.end(), p, p + n);
    nbits += static_cast<int>(8 * n);
  }
  std::vector<uint8_t> Finish() {
    Align();
    return buf;
  }
};

struct BitReader {
  const uint8_t *buf;
  size_t size;
  size_t bitpos = 0;

  BitReader(const std::vector<uint8_t> &b) : buf(b.data()), size(b.size()) {}

  [[noreturn]] void Fail(const char *what) {
    throw std::runtime_error(std::string("APER decode: ") + what);
  }
  int GetBit() {
    if (bitpos >= size * 8) Fail("unexpected end of buffer");
    int b = (buf[bitpos / 8] >> (7 - (bitpos % 8))) & 1;
    ++bitpos;
    return b;
  }
  uint64_t GetBits(int n) {
    uint64_t v = 0;
    for (int i = 0; i < n; ++i) v = (v << 1) | static_cast<uint64_t>(GetBit());
    return v;
  }
  void Align() {
    while (bitpos % 8 != 0) GetBit();
  }
  std::vector<uint8_t> GetAlignedBytes(size_t n) {
    Align();
    if (bitpos / 8 + n > size) Fail("unexpected end of buffer (bytes)");
    std::vector<uint8_t> out(buf + bitpos / 8, buf + bitpos / 8 + n);
    bitpos += 8 * n;
    return out;
  }
};

int BitsFor(uint64_t v) {  // bits needed to represent v (v>=1)
  int n = 0;
  while (v) {
    ++n;
    v >>= 1;
  }
  return n;
}
int BytesFor(uint64_t v) {  // bytes needed, at least 1
  int n = 1;
  while (v > 0xff) {
    ++n;
    v >>= 8;
  }
  return n;
}

// ------------------------------------------------------- APER primitives

// Constrained whole number, INTEGER(lb..ub), X.691 13.2 (aligned).
void PutConstrained(BitWriter &w, int64_t value, int64_t lb, int64_t ub) {
  if (value < lb || value > ub)
    throw std::invalid_argument("APER constrained integer out of range");
  uint64_t range = static_cast<uint64_t>(ub - lb) + 1;
  uint64_t v = static_cast<uint64_t>(value - lb);
  if (range == 1) return;
  if (range <= 255) {
    w.PutBits(v, BitsFor(range - 1));
  } else if (range <= 65536) {
    w.Align();
    uint8_t b[2] = {static_cast<uint8_t>(v >> 8), static_cast<uint8_t>(v)};
    w.PutAlignedBytes(b, 2);
  } else {
    int maxOctets = BytesFor(range - 1);
    int octets = BytesFor(v);
    w.PutBits(static_cast<uint64_t>(octets - 1), BitsFor(maxOctets - 1));
    w.Align();
    for (int i = octets - 1; i >= 0; --i) {
      uint8_t b = static_cast<uint8_t>(v >> (8 * i));
      w.PutAlignedBytes(&b, 1);
    }
  }
}

int64_t GetConstrained(BitReader &r, int64_t lb, int64_t ub) {
  uint64_t range = static_cast<uint64_t>(ub - lb) + 1;
  uint64_t v;
  if (range == 1) {
    v = 0;
  } else if (range <= 255) {
    v = r.GetBits(BitsFor(range - 1));
  } else if (range <= 65536) {
    auto b = r.GetAlignedBytes(2);
    v = (static_cast<uint64_t>(b[0]) << 8) | b[1];
  } else {
    int maxOctets = BytesFor(range - 1);
    int octets = static_cast<int>(r.GetBits(BitsFor(maxOctets - 1))) + 1;
    auto b = r.GetAlignedBytes(static_cast<size_t>(octets));
    v = 0;
    for (uint8_t x : b) v = (v << 8) | x;
  }
  if (v >= range) r.Fail("constrained integer out of range");
  return lb + static_cast<int64_t>(v);
}

// General length determinant, X.691 10.9 (aligned, no fragmentation).
void PutLength(BitWriter &w, size_t len) {
  w.Align();
  if (len < 128) {
    uint8_t b = static_cast<uint8_t>(len);
    w.PutAlignedBytes(&b, 1);
  } else if (len < 16384) {
    uint8_t b[2] = {static_cast<uint8_t>(0x80 | (len >> 8)),
                    static_cast<uint8_t>(len)};
    w.PutAlignedBytes(b, 2);
  } else {
    throw std::invalid_argument("APER length too large (fragmentation n/a)");
  }
}

size_t GetLength(BitReader &r) {
  r.Align();
  auto b = r.GetAlignedBytes(1);
  if (b[0] < 0x80) return b[0];
  if ((b[0] & 0xc0) == 0x80) {
    auto b2 = r.GetAlignedBytes(1);
    return ((b[0] & 0x3f) << 8) | b2[0];
  }
  r.Fail("fragmented length determinant unsupported");
}

// Normally small non-negative whole number, X.691 10.6.
void PutNormallySmall(BitWriter &w, uint64_t v) {
  if (v < 64) {
    w.PutBit(0);
    w.PutBits(v, 6);
  } else {
    w.PutBit(1);
    int n = BytesFor(v);
    PutLength(w, static_cast<size_t>(n));
    for (int i = n - 1; i >= 0; --i) {
      uint8_t b = static_cast<uint8_t>(v >> (8 * i));
      w.PutAlignedBytes(&b, 1);
    }
  }
}

uint64_t GetNormallySmall(BitReader &r) {
  if (r.GetBit() == 0) return r.GetBits(6);
  size_t n = GetLength(r);
  auto b = r.GetAlignedBytes(n);
  uint64_t v = 0;
  for (uint8_t x : b) v = (v << 8) | x;
  return v;
}

// Unconstrained INTEGER, X.691 13.2.4: length + two's complement octets.
void PutUnconstrainedInt(BitWriter &w, int64_t value) {
  uint8_t tmp[8];
  int n = 0;
  int64_t v = value;
  do {
    tmp[n++] = static_cast<uint8_t>(v & 0xff);
    v >>= 8;  // arithmetic shift
  } while (!((v == 0 && !(tmp[n - 1] & 0x80)) ||
             (v == -1 && (tmp[n - 1] & 0x80))));
  PutLength(w, static_cast<size_t>(n));
  for (int i = n - 1; i >= 0; --i) w.PutAlignedBytes(&tmp[i], 1);
}

int64_t GetUnconstrainedInt(BitReader &r) {
  size_t n = GetLength(r);
  if (n == 0 || n > 8) r.Fail("unconstrained integer length");
  auto b = r.GetAlignedBytes(n);
  int64_t v = (b[0] & 0x80) ? -1 : 0;
  for (uint8_t x : b) v = (v << 8) | x;
  return v;
}

// PrintableString(SIZE(lb..ub,...)) extensible size, X.691 26.
void PutPrintableStringExt(BitWriter &w, const std::string &s, int64_t lb,
                           int64_t ub) {
  int64_t len = static_cast<int64_t>(s.size());
  if (len >= lb && len <= ub) {
    w.PutBit(0);
    PutConstrained(w, len, lb, ub);
  } else {
    w.PutBit(1);
    PutLength(w, s.size());
  }
  w.PutAlignedBytes(reinterpret_cast<const uint8_t *>(s.data()), s.size());
}

std::string GetPrintableStringExt(BitReader &r, int64_t lb, int64_t ub) {
  size_t len;
  if (r.GetBit() == 0)
    len = static_cast<size_t>(GetConstrained(r, lb, ub));
  else
    len = GetLength(r);
  auto b = r.GetAlignedBytes(len);
  return std::string(b.begin(), b.end());
}

// SEQUENCE OF size: constrained if ub <= 65535, else general length
// determinant (X.691 20.6 / 10.9).
void PutSeqOfSize(BitWriter &w, size_t count, int64_t lb, int64_t ub) {
  if (ub <= 65535)
    PutConstrained(w, static_cast<int64_t>(count), lb, ub);
  else
    PutLength(w, count);
}

size_t GetSeqOfSize(BitReader &r, int64_t lb, int64_t ub) {
  if (ub <= 65535)
    return static_cast<size_t>(GetConstrained(r, lb, ub));
  return GetLength(r);
}

// Extensible SEQUENCE preamble: extension bit + root-optional bitmap.
// Encode side always writes ext=0 (root fields only).
void PutExtSeqHeader(BitWriter &w, const std::vector<bool> &optionalPresent) {
  w.PutBit(0);
  for (bool p : optionalPresent) w.PutBit(p ? 1 : 0);
}

// Returns extension-bit; fills bitmap. Caller parses root fields, then
// calls SkipExtensions() if the extension bit was set.
bool GetExtSeqHeader(BitReader &r, size_t nOptional,
                     std::vector<bool> &bitmap) {
  bool ext = r.GetBit() != 0;
  bitmap.assign(nOptional, false);
  for (size_t i = 0; i < nOptional; ++i) bitmap[i] = r.GetBit() != 0;
  return ext;
}

void SkipOpenType(BitReader &r) {
  size_t len = GetLength(r);
  r.GetAlignedBytes(len);
}

void SkipExtensions(BitReader &r) {
  uint64_t bitmapLen = GetNormallySmall(r) + 1;
  std::vector<bool> present;
  for (uint64_t i = 0; i < bitmapLen; ++i) present.push_back(r.GetBit() != 0);
  for (bool p : present)
    if (p) SkipOpenType(r);
}

void PutOpenType(BitWriter &w, const std::vector<uint8_t> &inner) {
  PutLength(w, inner.size());
  w.PutAlignedBytes(inner.data(), inner.size());
}

std::vector<uint8_t> GetOpenType(BitReader &r) {
  size_t len = GetLength(r);
  return r.GetAlignedBytes(len);
}

// Extensible CHOICE, root alternative.
void PutChoiceRoot(BitWriter &w, int idx, int rootCount) {
  w.PutBit(0);
  if (rootCount > 1) PutConstrained(w, idx, 0, rootCount - 1);
}
// Extensible CHOICE, extension alternative (open type wrapping).
void PutChoiceExtension(BitWriter &w, int extIdx,
                        const std::vector<uint8_t> &inner) {
  w.PutBit(1);
  PutNormallySmall(w, static_cast<uint64_t>(extIdx));
  PutOpenType(w, inner);
}
// Returns true if extension alternative; idx is root or extension index.
// For extension alternatives the caller must then GetOpenType().
bool GetChoice(BitReader &r, int rootCount, int &idx) {
  if (r.GetBit() == 0) {
    idx = rootCount > 1
              ? static_cast<int>(GetConstrained(r, 0, rootCount - 1))
              : 0;
    return false;
  }
  idx = static_cast<int>(GetNormallySmall(r));
  return true;
}

// REAL, X.691 20 (binary, base 2). Length determinant + content octets.
void PutReal(BitWriter &w, double value) {
  std::vector<uint8_t> content;
  if (std::isnan(value)) {
    content = {0x42};
  } else if (std::isinf(value)) {
    content = {static_cast<uint8_t>(value > 0 ? 0x40 : 0x41)};
  } else if (value != 0.0) {
    int sign = value < 0 ? 1 : 0;
    int exp2 = 0;
    double frac = std::frexp(std::fabs(value), &exp2);  // [0.5,1) * 2^exp2
    // Exact 53-bit integer mantissa, then strip trailing zero bits.
    uint64_t mantissa = static_cast<uint64_t>(std::ldexp(frac, 53));
    int exponent = exp2 - 53;
    while ((mantissa & 1u) == 0) {
      mantissa >>= 1;
      ++exponent;
    }
    // Exponent as minimal two's-complement octets.
    uint8_t expTmp[4];
    int expLen = 0;
    int e = exponent;
    do {
      expTmp[expLen++] = static_cast<uint8_t>(e & 0xff);
      e >>= 8;
    } while (!((e == 0 && !(expTmp[expLen - 1] & 0x80)) ||
               (e == -1 && (expTmp[expLen - 1] & 0x80))));
    int expCode = expLen == 1 ? 0 : expLen == 2 ? 1 : expLen == 3 ? 2 : 3;
    content.push_back(
        static_cast<uint8_t>(0x80 | (sign ? 0x40 : 0) | expCode));
    if (expCode == 3) content.push_back(static_cast<uint8_t>(expLen));
    for (int i = expLen - 1; i >= 0; --i) content.push_back(expTmp[i]);
    int mantBytes = BytesFor(mantissa);
    // asn1tools pads the mantissa with a leading zero octet when its top
    // bit is set; match it so encodings compare byte-for-byte.
    if ((mantissa >> (8 * (mantBytes - 1))) & 0x80) content.push_back(0);
    for (int i = mantBytes - 1; i >= 0; --i)
      content.push_back(static_cast<uint8_t>(mantissa >> (8 * i)));
  }
  PutLength(w, content.size());
  w.PutAlignedBytes(content.data(), content.size());
}

double GetReal(BitReader &r) {
  size_t len = GetLength(r);
  if (len == 0) return 0.0;
  auto b = r.GetAlignedBytes(len);
  if ((b[0] & 0xc0) == 0x40) {  // special values
    if (b[0] == 0x40) return std::numeric_limits<double>::infinity();
    if (b[0] == 0x41) return -std::numeric_limits<double>::infinity();
    return std::numeric_limits<double>::quiet_NaN();
  }
  if (!(b[0] & 0x80)) r.Fail("decimal REAL unsupported");
  int sign = (b[0] & 0x40) ? -1 : 1;
  int baseCode = (b[0] >> 4) & 0x3;
  int scaling = (b[0] >> 2) & 0x3;
  int expCode = b[0] & 0x3;
  size_t pos = 1;
  int expLen = expCode == 3 ? b[pos++] : expCode + 1;
  if (pos + expLen > b.size()) r.Fail("REAL exponent overruns content");
  int64_t exponent = (b[pos] & 0x80) ? -1 : 0;
  for (int i = 0; i < expLen; ++i) exponent = (exponent << 8) | b[pos++];
  uint64_t mantissa = 0;
  for (; pos < b.size(); ++pos) mantissa = (mantissa << 8) | b[pos];
  double base = baseCode == 0 ? 2.0 : baseCode == 1 ? 8.0 : 16.0;
  return sign * std::ldexp(static_cast<double>(mantissa), scaling) *
         std::pow(base, static_cast<double>(exponent));
}

// ---------------------------------------------------------- KPM pieces

// MeasurementType ::= CHOICE { measName, measID, ... } (measName only)
void PutMeasTypeName(BitWriter &w, const std::string &name) {
  PutChoiceRoot(w, 0, 2);
  PutPrintableStringExt(w, name, 1, 150);  // MeasurementTypeName
}

std::string GetMeasTypeName(BitReader &r) {
  int idx;
  bool ext = GetChoice(r, 2, idx);
  if (ext) {
    SkipOpenType(r);
    r.Fail("MeasurementType extension alternative unsupported");
  }
  if (idx != 0) r.Fail("measID MeasurementType unsupported (measName only)");
  return GetPrintableStringExt(r, 1, 150);
}

// MeasurementLabel with only noLabel present; LabelInfoList with one item.
void PutLabelInfoListNoLabel(BitWriter &w) {
  PutSeqOfSize(w, 1, 1, 2147483647);  // LabelInfoList
  PutExtSeqHeader(w, {});              // LabelInfoItem
  // MeasurementLabel: 21 root-optional fields, only noLabel (first) set.
  std::vector<bool> bitmap(21, false);
  bitmap[0] = true;
  PutExtSeqHeader(w, bitmap);
  w.PutBit(0);  // noLabel ENUMERATED {true,...}: ext bit, root idx implicit
}

void SkipLabelInfoList(BitReader &r) {
  size_t count = GetSeqOfSize(r, 1, 2147483647);
  for (size_t i = 0; i < count; ++i) {
    std::vector<bool> bm;
    bool itemExt = GetExtSeqHeader(r, 0, bm);  // LabelInfoItem
    bool labelExt = GetExtSeqHeader(r, 21, bm);  // MeasurementLabel
    for (size_t f = 0; f < bm.size(); ++f) {
      if (!bm[f]) continue;
      if (f == 0) {
        // noLabel ENUMERATED {true,...}
        if (r.GetBit() != 0) {
          GetNormallySmall(r);
          r.Fail("MeasurementLabel noLabel extension value unsupported");
        }
      } else {
        r.Fail("MeasurementLabel fields other than noLabel unsupported");
      }
    }
    if (labelExt) SkipExtensions(r);
    if (itemExt) SkipExtensions(r);
  }
}

// MeasurementInfoList ::= SEQUENCE (SIZE(1..65535)) OF MeasurementInfoItem
void PutMeasInfoList(BitWriter &w, const std::vector<std::string> &names) {
  PutSeqOfSize(w, names.size(), 1, 65535);
  for (const auto &name : names) {
    PutExtSeqHeader(w, {});  // MeasurementInfoItem (no root optionals)
    PutMeasTypeName(w, name);
    PutLabelInfoListNoLabel(w);
  }
}

std::vector<std::string> GetMeasInfoList(BitReader &r) {
  size_t count = GetSeqOfSize(r, 1, 65535);
  std::vector<std::string> names;
  for (size_t i = 0; i < count; ++i) {
    std::vector<bool> bm;
    bool ext = GetExtSeqHeader(r, 0, bm);  // MeasurementInfoItem
    names.push_back(GetMeasTypeName(r));
    SkipLabelInfoList(r);
    if (ext) SkipExtensions(r);
  }
  return names;
}

// UEID ::= CHOICE { gNB-UEID, gNB-DU-UEID, ... } -- gNB-DU-UEID only:
// UEID-GNB-DU ::= SEQUENCE { gNB-CU-UE-F1AP-ID (0..4294967295),
//                            ran-UEID OPTIONAL, ..., cell-RNTI OPTIONAL }
void PutUeId(BitWriter &w, int ueId) {
  if (ueId < 0) throw std::invalid_argument("ueId must be >= 0");
  PutChoiceRoot(w, 1, 7);
  PutExtSeqHeader(w, {false});  // ran-UEID absent
  PutConstrained(w, ueId, 0, 4294967295);
}

int GetUeId(BitReader &r) {
  int idx;
  bool ext = GetChoice(r, 7, idx);
  if (ext) {
    SkipOpenType(r);
    r.Fail("UEID extension alternative unsupported");
  }
  if (idx != 1) r.Fail("only gNB-DU-UEID UEID supported");
  std::vector<bool> bm;
  bool seqExt = GetExtSeqHeader(r, 1, bm);
  int64_t id = GetConstrained(r, 0, 4294967295);
  if (bm[0]) r.Fail("ran-UEID in UEID-GNB-DU unsupported");
  if (seqExt) SkipExtensions(r);
  return static_cast<int>(id);
}

// E2SM-KPM-ActionDefinition-Format1 (subscriptionInfo):
// SEQUENCE { measInfoList, granulPeriod, cellGlobalID OPTIONAL, ... }
void PutActionFormat1(BitWriter &w, const std::vector<std::string> &names,
                      long granulPeriodMs) {
  PutExtSeqHeader(w, {false});
  PutMeasInfoList(w, names);
  PutConstrained(w, granulPeriodMs, 1, 4294967295);  // GranularityPeriod
}

void GetActionFormat1(BitReader &r, SubscriptionInfo &out) {
  std::vector<bool> bm;
  bool ext = GetExtSeqHeader(r, 1, bm);
  out.measNames = GetMeasInfoList(r);
  out.granulPeriodMs =
      static_cast<long>(GetConstrained(r, 1, 4294967295));
  if (bm[0]) r.Fail("cellGlobalID in ActionDefinition-Format1 unsupported");
  if (ext) SkipExtensions(r);
}

template <typename F>
bool DecodeGuard(F &&f, std::string *err) {
  try {
    f();
    return true;
  } catch (const std::exception &e) {
    if (err) *err = e.what();
    return false;
  }
}

}  // namespace

// ------------------------------------------------------------- public API

std::vector<uint8_t> EncodeRanFunctionDescription(
    const std::vector<std::string> &measNames) {
  BitWriter w;
  // E2SM-KPM-RANfunction-Description: both style lists present.
  PutExtSeqHeader(w, {true, true});
  // RANfunction-Name (ranFunction-Instance absent)
  PutExtSeqHeader(w, {false});
  PutPrintableStringExt(w, "ORAN-E2SM-KPM", 1, 150);
  PutPrintableStringExt(w, "1.3.6.1.4.1.53148.1.3.2.2", 1, 1000);
  PutPrintableStringExt(w, "KPM Monitor", 1, 150);
  // ric-EventTriggerStyle-List (SIZE(1..63)): style 1 / format 1
  PutSeqOfSize(w, 1, 1, 63);
  PutExtSeqHeader(w, {});  // RIC-EventTriggerStyle-Item
  PutUnconstrainedInt(w, 1);                       // RIC-Style-Type
  PutPrintableStringExt(w, "Periodic Report", 1, 150);  // RIC-Style-Name
  PutUnconstrainedInt(w, 1);                       // RIC-Format-Type
  // ric-ReportStyle-List (SIZE(1..63)): style 5 only
  PutSeqOfSize(w, 1, 1, 63);
  PutExtSeqHeader(w, {});  // RIC-ReportStyle-Item
  PutUnconstrainedInt(w, 5);
  PutPrintableStringExt(w, "E2 Node Measurement for multiple UEs", 1, 150);
  PutUnconstrainedInt(w, 5);  // ric-ActionFormat-Type
  // measInfo-Action-List (SIZE(1..65535))
  PutSeqOfSize(w, measNames.size(), 1, 65535);
  for (const auto &name : measNames) {
    PutExtSeqHeader(w, {false});  // MeasurementInfo-Action-Item, measID absent
    PutPrintableStringExt(w, name, 1, 150);
  }
  PutUnconstrainedInt(w, 1);  // ric-IndicationHeaderFormat-Type
  PutUnconstrainedInt(w, 3);  // ric-IndicationMessageFormat-Type
  return w.Finish();
}

std::vector<uint8_t> EncodeEventTriggerDefinition(long reportingPeriodMs) {
  BitWriter w;
  PutExtSeqHeader(w, {});       // E2SM-KPM-EventTriggerDefinition
  PutChoiceRoot(w, 0, 1);       // eventDefinition-Format1 (only root alt)
  PutExtSeqHeader(w, {});       // Format1
  PutConstrained(w, reportingPeriodMs, 1, 4294967295);
  return w.Finish();
}

bool DecodeEventTriggerDefinition(const std::vector<uint8_t> &bytes,
                                  long &reportingPeriodMs, std::string *err) {
  return DecodeGuard(
      [&] {
        BitReader r(bytes);
        std::vector<bool> bm;
        bool ext = GetExtSeqHeader(r, 0, bm);
        int idx;
        bool choiceExt = GetChoice(r, 1, idx);
        if (choiceExt) {
          SkipOpenType(r);
          r.Fail("EventTriggerDefinition extension format unsupported");
        }
        bool fmtExt = GetExtSeqHeader(r, 0, bm);
        reportingPeriodMs =
            static_cast<long>(GetConstrained(r, 1, 4294967295));
        if (fmtExt) SkipExtensions(r);
        if (ext) SkipExtensions(r);
      },
      err);
}

std::vector<uint8_t> EncodeActionDefinitionFormat5(
    const std::vector<int> &ueIds, const std::vector<std::string> &measNames,
    long granulPeriodMs) {
  if (ueIds.size() < 2)
    throw std::invalid_argument(
        "MatchingUEidPerSubList requires at least 2 UE ids");
  // Inner Format5 SEQUENCE first (it is an extension alternative of the
  // actionDefinition-formats CHOICE, so it travels as an open type).
  BitWriter inner;
  PutExtSeqHeader(inner, {});  // Format5
  PutSeqOfSize(inner, ueIds.size(), 2, 65535);  // MatchingUEidPerSubList
  for (int id : ueIds) {
    PutExtSeqHeader(inner, {});  // MatchingUEidPerSubItem
    PutUeId(inner, id);
  }
  PutActionFormat1(inner, measNames, granulPeriodMs);

  BitWriter w;
  PutExtSeqHeader(w, {});        // E2SM-KPM-ActionDefinition
  PutUnconstrainedInt(w, 5);     // ric-Style-Type
  // Root alternatives: Format1,2,3. Extension: Format4=0, Format5=1.
  PutChoiceExtension(w, 1, inner.Finish());
  return w.Finish();
}

bool DecodeActionDefinition(const std::vector<uint8_t> &bytes,
                            SubscriptionInfo &out, std::string *err) {
  return DecodeGuard(
      [&] {
        BitReader r(bytes);
        std::vector<bool> bm;
        bool ext = GetExtSeqHeader(r, 0, bm);
        out = SubscriptionInfo{};
        out.styleType = static_cast<long>(GetUnconstrainedInt(r));
        int idx;
        bool choiceExt = GetChoice(r, 3, idx);  // root: Format1,2,3
        if (!choiceExt && idx == 0) {
          GetActionFormat1(r, out);  // style 1, no UE list
        } else if (choiceExt && idx == 1) {
          auto innerBytes = GetOpenType(r);  // Format5
          BitReader ir(innerBytes);
          bool fmtExt = GetExtSeqHeader(ir, 0, bm);
          size_t count = GetSeqOfSize(ir, 2, 65535);
          for (size_t i = 0; i < count; ++i) {
            bool itemExt = GetExtSeqHeader(ir, 0, bm);
            out.ueIds.push_back(GetUeId(ir));
            if (itemExt) SkipExtensions(ir);
          }
          GetActionFormat1(ir, out);
          if (fmtExt) SkipExtensions(ir);
        } else {
          r.Fail("unsupported ActionDefinition format (only 1 and 5)");
        }
        if (ext) SkipExtensions(r);
      },
      err);
}

std::vector<uint8_t> EncodeIndicationHeaderFormat1(
    const std::array<uint8_t, 8> &ntpTimestamp) {
  BitWriter w;
  // Format1: 4 root-optional PrintableStrings, all absent.
  PutExtSeqHeader(w, {false, false, false, false});
  w.PutAlignedBytes(ntpTimestamp.data(), 8);  // TimeStamp OCTET STRING(8)
  return w.Finish();
}

bool DecodeIndicationHeaderFormat1(const std::vector<uint8_t> &bytes,
                                   std::array<uint8_t, 8> &ntpTimestamp,
                                   std::string *err) {
  return DecodeGuard(
      [&] {
        BitReader r(bytes);
        std::vector<bool> bm;
        bool ext = GetExtSeqHeader(r, 4, bm);
        auto ts = r.GetAlignedBytes(8);
        std::memcpy(ntpTimestamp.data(), ts.data(), 8);
        const int64_t ub[4] = {15, 400, 8, 32};
        for (int i = 0; i < 4; ++i)
          if (bm[i]) GetPrintableStringExt(r, 0, ub[i]);
        if (ext) SkipExtensions(r);
      },
      err);
}

std::vector<uint8_t> EncodeIndicationMessageFormat3(
    const std::vector<UeReport> &reports,
    const std::vector<std::string> &measNames, long granulPeriodMs) {
  if (reports.empty())
    throw std::invalid_argument("ueMeasReportList must not be empty");
  BitWriter inner;
  PutExtSeqHeader(inner, {});  // Format3
  PutSeqOfSize(inner, reports.size(), 1, 65535);  // UEMeasurementReportList
  for (const auto &rep : reports) {
    if (rep.values.size() != measNames.size())
      throw std::invalid_argument(
          "UeReport values must align with measNames");
    PutExtSeqHeader(inner, {});  // UEMeasurementReportItem
    PutUeId(inner, rep.ueId);
    // measReport: IndicationMessage-Format1, measInfoList+granulPeriod set
    PutExtSeqHeader(inner, {true, true});
    PutSeqOfSize(inner, 1, 1, 65535);  // MeasurementData: one record set
    PutExtSeqHeader(inner, {false});   // MeasurementDataItem, no incomplete
    PutSeqOfSize(inner, rep.values.size(), 1, 2147483647);  // measRecord
    for (double v : rep.values) {
      // MeasurementRecordItem CHOICE root: integer=0, real=1, noValue=2
      if (std::isnan(v)) {
        PutChoiceRoot(inner, 2, 3);  // noValue NULL: no content
      } else {
        PutChoiceRoot(inner, 1, 3);
        PutReal(inner, v);
      }
    }
    PutMeasInfoList(inner, measNames);
    PutConstrained(inner, granulPeriodMs, 1, 4294967295);
  }

  BitWriter w;
  PutExtSeqHeader(w, {});  // E2SM-KPM-IndicationMessage
  // Root alternatives: Format1,2. Extension: Format3=0.
  PutChoiceExtension(w, 0, inner.Finish());
  return w.Finish();
}

bool DecodeIndicationMessageFormat3(const std::vector<uint8_t> &bytes,
                                    std::vector<UeReport> &reports,
                                    std::vector<std::string> &measNames,
                                    long &granulPeriodMs, std::string *err) {
  return DecodeGuard(
      [&] {
        BitReader r(bytes);
        std::vector<bool> bm;
        bool ext = GetExtSeqHeader(r, 0, bm);
        int idx;
        bool choiceExt = GetChoice(r, 2, idx);  // root: Format1,2
        if (!choiceExt || idx != 0)
          r.Fail("only indicationMessage-Format3 supported");
        auto innerBytes = GetOpenType(r);
        BitReader ir(innerBytes);
        bool fmtExt = GetExtSeqHeader(ir, 0, bm);
        size_t count = GetSeqOfSize(ir, 1, 65535);
        reports.clear();
        for (size_t i = 0; i < count; ++i) {
          bool itemExt = GetExtSeqHeader(ir, 0, bm);
          UeReport rep;
          rep.ueId = GetUeId(ir);
          std::vector<bool> repBm;
          bool repExt = GetExtSeqHeader(ir, 2, repBm);  // Format1 measReport
          size_t dataCount = GetSeqOfSize(ir, 1, 65535);
          for (size_t d = 0; d < dataCount; ++d) {
            bool dataExt = GetExtSeqHeader(ir, 1, bm);
            size_t recCount = GetSeqOfSize(ir, 1, 2147483647);
            for (size_t k = 0; k < recCount; ++k) {
              int cidx;
              bool cext = GetChoice(ir, 3, cidx);
              double v;
              if (cext) {
                SkipOpenType(ir);
                v = std::numeric_limits<double>::quiet_NaN();
              } else if (cidx == 0) {
                v = static_cast<double>(GetConstrained(ir, 0, 4294967295));
              } else if (cidx == 1) {
                v = GetReal(ir);
              } else {
                v = std::numeric_limits<double>::quiet_NaN();
              }
              if (d == 0) rep.values.push_back(v);
            }
            if (bm[0]) {  // incompleteFlag ENUMERATED {true,...}
              if (ir.GetBit() != 0) GetNormallySmall(ir);
            }
            if (dataExt) SkipExtensions(ir);
          }
          if (repBm[0]) measNames = GetMeasInfoList(ir);
          if (repBm[1])
            granulPeriodMs =
                static_cast<long>(GetConstrained(ir, 1, 4294967295));
          if (repExt) SkipExtensions(ir);
          if (itemExt) SkipExtensions(ir);
          reports.push_back(rep);
        }
        if (fmtExt) SkipExtensions(ir);
        if (ext) SkipExtensions(r);
      },
      err);
}

}  // namespace kpm
}  // namespace e2node
