#!/usr/bin/env python3
"""Cross-check libe2node KPM APER bytes against asn1tools + the srsRAN
Python xApp packer (the exact decoder the KPI monitor xApp uses).

Usage:
  pip install asn1tools   (or PYTHONPATH=<dir with asn1tools>)
  make -j2 && python3 crosscheck_kpm.py

Runs ./test_codec, extracts its "KPM <name> hex=..." payload dumps, then:
  * decodes trigger/action5/ranfuncdesc/header/message with asn1tools
    compiled from ../asn1/e2sm-v5.00.asn + e2sm-kpm-v4.00.asn ('per' =
    aligned PER), asserting field values;
  * decodes header/message with the srsRAN packer
    (../src/srsran-oran-sc-ric/xApps/python/lib/asn1/e2sm_kpm_packer.py)
    and asserts per-UE KPI values;
  * re-encodes trigger/action5 with the packer and asserts byte equality
    with libe2node's output.
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NAMES = ["L1M.SS-RSRP.UEID", "L1M.SS-RSRQ.UEID", "L1M.SS-SINR.UEID",
         "CARR.WBCQI.UEID", "RRU.BandwidthDl.UEID"]

try:
    import asn1tools
except ImportError:
    sys.exit("asn1tools not available: pip install asn1tools")

sys.path.insert(
    0, os.path.join(HERE, "..", "src", "srsran-oran-sc-ric", "xApps",
                    "python", "lib", "asn1"))
from e2sm_kpm_packer import e2sm_kpm_packer  # noqa: E402


def main():
    out = subprocess.run([os.path.join(HERE, "test_codec")],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr
    payloads = dict(re.findall(r"KPM (\w+) hex=([0-9a-f]+)", out.stdout))
    assert set(payloads) == {"trigger", "action5", "ranfuncdesc", "header",
                             "message"}, payloads.keys()
    raw = {k: bytes.fromhex(v) for k, v in payloads.items()}

    codec = asn1tools.compile_files(
        [os.path.join(HERE, "..", "asn1", "e2sm-v5.00.asn"),
         os.path.join(HERE, "..", "asn1", "e2sm-kpm-v4.00.asn")], "per")

    trig = codec.decode("E2SM-KPM-EventTriggerDefinition", raw["trigger"])
    assert trig["eventDefinition-formats"][1]["reportingPeriod"] == 1000, trig
    print("ok: asn1tools decodes trigger, reportingPeriod=1000")

    act = codec.decode("E2SM-KPM-ActionDefinition", raw["action5"])
    fmt5 = act["actionDefinition-formats"][1]
    assert act["ric-Style-Type"] == 5
    ue_ids = [i["ueID"][1]["gNB-CU-UE-F1AP-ID"]
              for i in fmt5["matchingUEidList"]]
    meas = [m["measType"][1]
            for m in fmt5["subscriptionInfo"]["measInfoList"]]
    assert ue_ids == [1, 2] and meas == NAMES, (ue_ids, meas)
    assert fmt5["subscriptionInfo"]["granulPeriod"] == 1000
    print("ok: asn1tools decodes action5, ues=[1,2], 5 meas names")

    desc = codec.decode("E2SM-KPM-RANfunction-Description",
                        raw["ranfuncdesc"])
    assert desc["ranFunction-Name"]["ranFunction-ShortName"] == "ORAN-E2SM-KPM"
    assert desc["ranFunction-Name"]["ranFunction-E2SM-OID"] == \
        "1.3.6.1.4.1.53148.1.3.2.2"
    report = desc["ric-ReportStyle-List"][0]
    assert report["ric-ReportStyle-Type"] == 5
    assert report["ric-ActionFormat-Type"] == 5
    assert report["ric-IndicationHeaderFormat-Type"] == 1
    assert report["ric-IndicationMessageFormat-Type"] == 3
    assert [m["measName"] for m in report["measInfo-Action-List"]] == NAMES
    print("ok: asn1tools decodes RANfunction-Description, style 5")

    packer = e2sm_kpm_packer()
    assert packer.pack_event_trigger_def(1000) == raw["trigger"]
    assert packer.pack_action_def_format5([1, 2], NAMES, 1000) == \
        raw["action5"]
    print("ok: srsRAN packer trigger/action5 bytes == libe2node bytes")

    hdr = packer.unpack_indication_header_format1(raw["header"])
    assert hdr["colletStartTime"] == bytes.fromhex("e93c2a0000000000"), hdr
    print("ok: srsRAN packer decodes indication header Format1")

    msg = packer.unpack_indication_message(raw["message"])
    reports = msg["indicationMessage-formats"][1]["ueMeasReportList"]
    assert len(reports) == 2
    expected = {1: [-85.5, -11.0, 12.25, 15.0, 100.0],
                2: [-92.25, -14.5, 3.5, 9.0, 100.0]}
    for rep in reports:
        ue_id = rep["ueID"][1]["gNB-CU-UE-F1AP-ID"]
        values = [v[1] for v in
                  rep["measReport"]["measData"][0]["measRecord"]]
        meas = [m["measType"][1] for m in rep["measReport"]["measInfoList"]]
        assert meas == NAMES, meas
        assert values == expected[ue_id], (ue_id, values)
    print("ok: srsRAN packer decodes indication message Format3, "
          "per-UE RSRP/RSRQ/SINR/CQI/bandwidth values match")
    print("ALL CROSS-CHECKS PASSED")


if __name__ == "__main__":
    main()
