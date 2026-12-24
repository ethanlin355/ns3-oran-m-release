#!/usr/bin/env python3
"""Dissect libe2node's offline PDUs with Wireshark's E2AP dissector.

Runs ./test_codec, extracts the E2SetupRequest / RICsubscriptionRequest /
RICsubscriptionResponse / RICindication hex dumps, wraps each in an
Ethernet/IP/SCTP DATA chunk with PPID 70 (E2AP), writes a pcap, and runs
tshark over it. Fails if tshark reports malformed E2AP or does not
recognise all four procedure codes.

Usage: make -j2 && python3 wireshark_check.py [out.pcap]
"""
import os
import re
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# CRC32c (Castagnoli) for the SCTP checksum.
_POLY = 0x82F63B78
_TABLE = []
for i in range(256):
    crc = i
    for _ in range(8):
        crc = (crc >> 1) ^ (_POLY if crc & 1 else 0)
    _TABLE.append(crc)


def crc32c(data, crc=0xFFFFFFFF):
    for b in data:
        crc = _TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def sctp_packet(src_port, dst_port, tsn, payload):
    # DATA chunk: type 0, flags B|E, length, TSN, stream 0, SSN 0, PPID 70
    chunk_len = 16 + len(payload)
    chunk = struct.pack("!BBHIHHI", 0, 0x03, chunk_len, tsn, 0, 0, 70)
    chunk += payload
    chunk += b"\x00" * ((4 - chunk_len % 4) % 4)
    header = struct.pack("!HHII", src_port, dst_port, 0x12345678, 0)
    packet = header + chunk
    csum = crc32c(packet)
    packet = packet[:8] + struct.pack("<I", csum) + packet[12:]
    # IPv4 header (no options), protocol 132 (SCTP)
    total_len = 20 + len(packet)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0x4000, 64,
                     132, 0, bytes([127, 0, 0, 1]), bytes([127, 0, 0, 1]))
    # IP checksum
    words = struct.unpack("!10H", ip)
    s = sum(words)
    s = (s & 0xFFFF) + (s >> 16)
    ip = ip[:10] + struct.pack("!H", ~s & 0xFFFF) + ip[12:]
    eth = bytes.fromhex("0200000000020200000000010800")
    return eth + ip + packet


def main():
    out_pcap = sys.argv[1] if len(sys.argv) > 1 else "/tmp/e2ap_test.pcap"
    out = subprocess.run([os.path.join(HERE, "test_codec")],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr
    pdus = {}
    for name in ("E2SetupRequest", "RICsubscriptionRequest",
                 "RICsubscriptionResponse", "RICindication"):
        m = re.search(name + r" hex=([0-9a-f]+)", out.stdout)
        assert m, name
        pdus[name] = bytes.fromhex(m.group(1))

    # node -> RIC for setup/indication/subscription-response,
    # RIC -> node for subscription request. E2 port 36421.
    frames = [
        sctp_packet(50000, 36421, 1, pdus["E2SetupRequest"]),
        sctp_packet(36421, 50000, 2, pdus["RICsubscriptionRequest"]),
        sctp_packet(50000, 36421, 3, pdus["RICsubscriptionResponse"]),
        sctp_packet(50000, 36421, 4, pdus["RICindication"]),
    ]
    with open(out_pcap, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, frame in enumerate(frames):
            f.write(struct.pack("<IIII", 1700000000 + i, 0, len(frame),
                                len(frame)))
            f.write(frame)
    print("wrote", out_pcap)

    tshark = subprocess.run(
        ["tshark", "-r", out_pcap, "-Y", "e2ap", "-T", "fields",
         "-e", "frame.number", "-e", "e2ap.procedureCode",
         "-e", "_ws.malformed"],
        capture_output=True, text=True)
    print(tshark.stdout)
    if tshark.returncode != 0:
        print(tshark.stderr)
        sys.exit("tshark failed")
    rows = [ln.split("\t") for ln in tshark.stdout.strip().splitlines()]
    assert len(rows) == 4, rows
    assert [r[1] for r in rows] == ["1", "8", "8", "5"], rows
    # Setup/subscription frames must dissect cleanly. The indication frame
    # trips a known tshark 4.2.2 dissector bug (epan/asn1.c assertion
    # "lenE < len - 1") when dissecting short REAL values (3-octet REAL
    # content, e.g. 15.0 = 03 80 00 0f); 4-octet REALs dissect fine and
    # asn1tools decodes all of them (see crosscheck_kpm.py). Treat only
    # that specific assertion as a warning.
    for r in rows[:3]:
        assert len(r) < 3 or not r[2], rows
    if len(rows[3]) >= 3 and rows[3][2]:
        assert "Dissector bug" in rows[3][2] and "lenE" in rows[3][2], rows
        print("warning: tshark dissector bug on short REAL in indication "
              "(known tshark 4.2.2 issue, encoding is asn1tools-valid)")
    print("ok: tshark dissects setup(1)/subscription(8,8)/indication(5)")

    # KPM sub-dissection: RAN function description in the setup frame and
    # indication header/message structure.
    detail = subprocess.run(
        ["tshark", "-r", out_pcap, "-Y", "frame.number==1", "-V"],
        capture_output=True, text=True)
    for needle in ("ORAN-E2SM-KPM", "1.3.6.1.4.1.53148.1.3.2.2",
                   "L1M.SS-RSRP.UEID", "RRU.BandwidthDl.UEID"):
        assert needle in detail.stdout, needle
    detail = subprocess.run(
        ["tshark", "-r", out_pcap, "-Y", "frame.number==4", "-V"],
        capture_output=True, text=True)
    for needle in ("indicationHeader-Format1", "indicationMessage-Format3",
                   "gNB-CU-UE-F1AP-ID: 1", "real: -85.5"):
        assert needle in detail.stdout, needle
    print("ok: tshark E2SM-KPM sub-dissection shows RAN function, "
          "header Format1, message Format3, UE id, REAL value")
    print("ALL WIRESHARK CHECKS PASSED")


if __name__ == "__main__":
    main()
