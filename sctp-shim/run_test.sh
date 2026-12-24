#!/bin/bash
# Echo test: stock SCTP API + LD_PRELOAD shim, loopback, PPID 70.
# Live tshark capture needs CAP_NET_RAW (not granted in this VM), so
# the pcap is produced by the shim's SCTP_SHIM_PCAP tap on the server
# process and then dissected with tshark -r.
set -u
cd "$(dirname "$0")"
PCAP="${1:-../pcap/shim-echo.pcap}"
mkdir -p "$(dirname "$PCAP")"
SHIM="$PWD/libsctp_usrsctp_shim.so"
SRV_LOG="$(mktemp)"
CLI_LOG="$(mktemp)"
trap 'rm -f "$SRV_LOG" "$CLI_LOG"' EXIT

echo "== live capture check (expected to fail without CAP_NET_RAW) =="
timeout 2 tshark -i lo -c 1 -w /tmp/shim-live-check.pcap 2>&1 | tail -2 || true

echo "== starting echo server (LD_PRELOAD shim, pcap tap on server) =="
SCTP_SHIM_DEBUG=1 SCTP_SHIM_PCAP="$PCAP" LD_PRELOAD="$SHIM" \
    timeout 15 ./tests/sctp_echo_server 36421 2 >"$SRV_LOG" 2>&1 &
SRV_PID=$!
sleep 1

echo "== running echo client (LD_PRELOAD shim) =="
SCTP_SHIM_DEBUG=1 LD_PRELOAD="$SHIM" \
    timeout 15 ./tests/sctp_echo_client 127.0.0.1 36421 36422 >"$CLI_LOG" 2>&1
CLI_RC=$?
wait $SRV_PID
SRV_RC=$?

echo "--- server log ---"; cat "$SRV_LOG"
echo "--- client log ---"; cat "$CLI_LOG"
echo "server_rc=$SRV_RC client_rc=$CLI_RC"
if [ "$SRV_RC" -ne 0 ] || [ "$CLI_RC" -ne 0 ]; then
    echo "ECHO TEST FAILED"
    exit 1
fi

echo "== tshark dissection of $PCAP =="
tshark -r "$PCAP" -d udp.port==36421,sctp -d udp.port==36422,sctp \
    -Y sctp 2>/dev/null
echo "== SCTP DATA chunks (PPID) =="
tshark -r "$PCAP" -d udp.port==36421,sctp -d udp.port==36422,sctp \
    -Y 'sctp.data_payload_proto_id' \
    -T fields -e frame.number -e ip.src -e udp.srcport \
    -e ip.dst -e udp.dstport -e sctp.srcport -e sctp.dstport \
    -e sctp.data_payload_proto_id -e sctp.data_sid 2>/dev/null
if tshark -r "$PCAP" -d udp.port==36421,sctp -d udp.port==36422,sctp \
        -Y 'sctp.data_payload_proto_id == 70' -T fields \
        -e frame.number 2>/dev/null | grep -q .; then
    echo "PPID 70 DATA chunk confirmed in pcap"
else
    echo "PPID 70 DATA chunk NOT FOUND"
    exit 1
fi
echo "== extra: nonblock/no-bind client, 100KB, 2 sequential clients =="
LD_PRELOAD="$SHIM" timeout 20 ./tests/sctp_extra_test server 36421 >"$SRV_LOG" 2>&1 &
SRV_PID=$!
sleep 1
LD_PRELOAD="$SHIM" timeout 20 ./tests/sctp_extra_test client-nobind 36421
C1=$?
LD_PRELOAD="$SHIM" timeout 20 ./tests/sctp_extra_test client-plain 36421 36423
C2=$?
wait $SRV_PID; SRV_RC=$?
cat "$SRV_LOG"
echo "extra: server_rc=$SRV_RC client1_rc=$C1 client2_rc=$C2"
[ "$SRV_RC" -eq 0 ] && [ "$C1" -eq 0 ] && [ "$C2" -eq 0 ] || { echo "EXTRA TEST FAILED"; exit 1; }

echo "== extra: explicit UDP ports (RFC6951-style 9899/9900) =="
SCTP_SHIM_UDP_PORT=9899 LD_PRELOAD="$SHIM" \
    timeout 15 ./tests/sctp_echo_server 36421 2 >"$SRV_LOG" 2>&1 &
SRV_PID=$!
sleep 1
SCTP_SHIM_UDP_PORT=9900 SCTP_SHIM_REMOTE_UDP_PORT=9899 LD_PRELOAD="$SHIM" \
    timeout 15 ./tests/sctp_echo_client 127.0.0.1 36421 36422
CLI_RC=$?
wait $SRV_PID; SRV_RC=$?
cat "$SRV_LOG"
echo "env-ports: server_rc=$SRV_RC client_rc=$CLI_RC"
[ "$SRV_RC" -eq 0 ] && [ "$CLI_RC" -eq 0 ] || { echo "ENV PORT TEST FAILED"; exit 1; }

echo "ECHO TEST PASSED"
