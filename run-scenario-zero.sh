#!/usr/bin/env bash
# Scenario Zero (ns-O-RAN): 1 LTE eNB + 4 mmWave gNBs, 12 moving McUEs,
# E2AP capture with tshark, KPI xApp subscribed to UEs 1..12.
set -uo pipefail
cd "$(dirname "$0")"; ROOT="$PWD"
mkdir -p results logs pcap
BIN="$ROOT/ns3-mmwave/build/scratch/ns3.42-kpi-monitor-scenario-optimized"

echo "== RIC up (bridge) =="
(cd ric && docker compose up -d dbaas >/dev/null 2>&1)
for i in $(seq 1 30); do
  (cd ric && docker compose exec -T dbaas redis-cli ping 2>/dev/null | grep -q PONG) && break
  sleep 1
done
(cd ric && docker compose up -d rtmgr_sim submgr e2mgr e2term python_xapp_runner >/dev/null 2>&1)
sleep 12

echo "== tshark E2AP capture =="
rm -f pcap/scenario-zero-e2ap.pcap
docker rm -f e2ap-capture >/dev/null 2>&1 || true
docker run -d --name e2ap-capture --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN \
  -v "$ROOT/pcap:/pcap" --entrypoint tcpdump \
  nexus3.o-ran-sc.org:10002/o-ran-sc/ric-plt-e2:6.0.8 \
  -i any -U 'sctp port 36421' -w /pcap/scenario-zero-e2ap.pcap > logs/tshark.log 2>&1
TSHARK_PID=docker
sleep 2

echo "== scenario zero: 4 gNB, 12 moving UEs, 20 s =="
rm -f results/scenario-zero-kpi.csv
"$BIN" --ricIp=10.0.2.10 --ricPort=36421 --localIp=0.0.0.0 \
  --numGnbs=4 --numUes=12 --movingUes=true --simTime=20 --reportPeriod=1 \
  --csvFile="$ROOT/results/scenario-zero-kpi.csv" > logs/scenario-zero.log 2>&1 &
SCEN_PID=$!
for i in $(seq 1 60); do
  grep -q 'E2SetupResponse received' logs/scenario-zero.log && break
  kill -0 "$SCEN_PID" 2>/dev/null || { echo "scenario exited early:"; tail -20 logs/scenario-zero.log; docker stop e2ap-capture >/dev/null 2>&1; exit 1; }
  sleep 2
done
tail -3 logs/scenario-zero.log
curl -s -m 5 http://127.0.0.1:8080/ric/v1/get_all_e2nodes; echo

echo "== KPI monitor xApp (UEs 1..12) =="
rm -rf ric/xApps/python/results
(cd ric && docker compose exec -T python_xapp_runner \
  python3 /opt/xApps/kpimon_xapp.py --rmr_port 4560 \
    --ue_ids 1,2,3,4,5,6,7,8,9,10,11,12 \
    --submgr_debug_url http://10.0.2.13:8080 \
    --out_dir /opt/xApps/results) > logs/kpimon-xapp-zero.log 2>&1 &
XAPP_PID=$!

wait "$SCEN_PID"; echo "scenario exit: $?"
sleep 3; kill "$XAPP_PID" 2>/dev/null || true
docker stop e2ap-capture >/dev/null 2>&1 || true; docker rm e2ap-capture >/dev/null 2>&1 || true
sleep 1
[ -f ric/xApps/python/results/kpi-monitor.csv ] && \
  cp ric/xApps/python/results/kpi-monitor.csv results/scenario-zero-xapp.csv
echo "== xApp indications =="; grep -c 'RIC Indication' logs/kpimon-xapp-zero.log || true
echo "== tshark E2AP decode =="
tshark -r pcap/scenario-zero-e2ap.pcap -Y e2ap -T fields -e frame.number -e e2ap.procedureCode -e _ws.col.Info 2>/dev/null | tee results/scenario-zero-tshark.txt | head -30
echo "..."; wc -l results/scenario-zero-tshark.txt results/scenario-zero-kpi.csv results/scenario-zero-xapp.csv
