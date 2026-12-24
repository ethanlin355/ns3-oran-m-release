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

#include "aper_primitives.inc"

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
