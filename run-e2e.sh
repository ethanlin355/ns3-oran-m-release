#!/usr/bin/env bash
# End-to-end: RIC (already up via ric/ricctl.sh up) + ns3-mmWave scenario
# (1 static UE) + KPI monitor xApp over E2.
# Order matters: e2term is restarted first (a killed SCTP peer can wedge
# the userspace SCTP association), then the scenario connects and does
# E2 Setup, then the xApp discovers the live node and subscribes.
# Captures E2 SCTP traffic via the shim pcap tap (live capture needs
# CAP_NET_RAW, unavailable on this VM; on a normal host use
#   tshark -i lo -d udp.port==36421,sctp -Y e2ap
# or, with kernel SCTP, tshark -i any -Y e2ap).
set -u
cd "$(dirname "$0")"
ROOT="$PWD"
mkdir -p results pcap logs
POD="podman --storage-driver vfs --root $ROOT/containers-storage-vfs --runroot /run/containers/storage-vfs"
export no_proxy=127.0.0.1,127.0.0.10,127.0.0.11,127.0.0.13,127.0.0.15,127.0.0.20,localhost
export NO_PROXY="$no_proxy"

echo "== restarting e2term (clean SCTP state) =="
./ric/ricctl.sh up-e2term >/dev/null 2>&1
# e2mgr rejects re-setup for 10 s after a RAN disconnects
# ("nodeB entity disconnection in progress"); outwait it.
sleep 16
./ric/ricctl.sh status 2>/dev/null | tail -8

echo "== starting ns3-mmWave scenario (1 static UE, E2 to 127.0.0.1:36421) =="
rm -f pcap/e2-kpimon.pcap results/kpi-scenario.csv
LD_PRELOAD="$ROOT/sctp-shim/libsctp_usrsctp_shim.so" \
SCTP_SHIM_PCAP="$ROOT/pcap/e2-kpimon.pcap" \
  "$ROOT/ns3-mmwave/build/scratch/ns3.42-kpi-monitor-scenario-optimized" \
    --ricIp=127.0.0.1 --localIp=127.0.0.1 \
    --csvFile="$ROOT/results/kpi-scenario.csv" \
  > logs/ns3-scenario.log 2>&1 &
SCEN_PID=$!

echo "== waiting for E2 Setup =="
for i in $(seq 1 60); do
  grep -q 'E2SetupResponse received' logs/ns3-scenario.log && break
  kill -0 $SCEN_PID 2>/dev/null || break
  sleep 2
done
tail -5 logs/ns3-scenario.log
curl -s --noproxy '*' -m 5 http://127.0.0.13:8080/ric/v1/get_all_e2nodes; echo

echo "== starting KPI monitor xApp (discovers E2 node, subscribes style 5) =="
rm -rf ric/xApps/python/results
$POD run --rm --network host --name kpimon_xapp \
  -e PYTHONUNBUFFERED=1 \
  -e PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION=python \
  -e RMR_SEED_RT=/opt/ric/config/uta-rtg.rt \
  -e RMR_SRC_ID=127.0.0.20 -e RMR_CTL_PORT=14564 -e RMR_RTG_SVC= \
  -e no_proxy="$no_proxy" -e NO_PROXY="$NO_PROXY" \
  -e XAPP_IP=127.0.0.20 -e SUB_MGR_URI=http://127.0.0.13:8088/ric/v1 \
  -v "$ROOT/ric/ric/configs-hostnet/routes.rtg:/opt/ric/config/uta-rtg.rt" \
  -v "$ROOT/ric/xApps/python:/opt/xApps" \
  localhost/python_xapp_runner:m-release \
  python3 /opt/xApps/kpimon_xapp.py --rmr_port 4562 ${XAPP_EXTRA_ARGS:-} \
    --submgr_debug_url http://127.0.0.13:8080 \
    --out_dir /opt/xApps/results \
  > logs/kpimon-xapp.log 2>&1 &
XAPP_PID=$!

wait $SCEN_PID
echo "scenario exit: $?"
tail -25 logs/ns3-scenario.log

sleep 3
echo "== stopping xApp =="
$POD stop -t 5 kpimon_xapp >/dev/null 2>&1 || kill $XAPP_PID 2>/dev/null
wait $XAPP_PID 2>/dev/null
tail -40 logs/kpimon-xapp.log

echo "== results =="
ls -l results pcap/e2-kpimon.pcap 2>/dev/null
[ -f ric/xApps/python/results/kpi-monitor.csv ] && \
  cp ric/xApps/python/results/kpi-monitor.csv results/ && \
  cp ric/xApps/python/results/kpi-monitor.jsonl results/ 2>/dev/null
cat results/kpi-monitor.csv 2>/dev/null
echo "== tshark E2AP decode =="
tshark -r pcap/e2-kpimon.pcap -d udp.port==36421,sctp \
  -Y e2ap -T fields -e frame.number -e e2ap.procedureCode \
  -e _ws.col.Info 2>/dev/null | head -30
