#!/usr/bin/env bash
# End-to-end on Ubuntu: bridge-network RIC (ric/docker-compose.yml, kernel
# SCTP, no shim), ns3 scenario on the host, KPI xApp in its runner container.
# E2 goes host -> 10.0.2.10:36421 (e2term bridge IP, no NAT). The host needs
# a route into 10.0.2.0/24, which Docker's bridge provides on Linux.
set -euo pipefail
cd "$(dirname "$0")"; ROOT="$PWD"
mkdir -p results logs
BIN="$ROOT/ns3-mmwave/build/scratch/ns3.42-kpi-monitor-scenario-optimized"
[ -x "$BIN" ] || { echo "scenario not built; run ./setup-ubuntu.sh first"; exit 1; }

echo "== RIC up (bridge) =="
(cd ric && docker compose up -d dbaas)
for i in $(seq 1 30); do
  (cd ric && docker compose exec -T dbaas redis-cli ping 2>/dev/null | grep -q PONG) && break
  sleep 1
done
(cd ric && docker compose up -d rtmgr_sim submgr e2mgr e2term python_xapp_runner)
# e2mgr rejects re-setup for 10 s after a RAN disconnects; outwait any prior run.
sleep 12
curl -s -m 5 http://127.0.0.1:8080/ric/v1/get_all_e2nodes; echo

echo "== scenario: 1 static UE, E2 to 10.0.2.10:36421 (kernel SCTP, no shim) =="
rm -f results/kpi-scenario.csv
"$BIN" --ricIp=10.0.2.10 --ricPort=36421 --localIp=0.0.0.0 \
  --csvFile="$ROOT/results/kpi-scenario.csv" > logs/ns3-scenario.log 2>&1 &
SCEN_PID=$!
for i in $(seq 1 60); do
  grep -q 'E2SetupResponse received' logs/ns3-scenario.log && break
  kill -0 "$SCEN_PID" 2>/dev/null || { echo "scenario exited early:"; tail -20 logs/ns3-scenario.log; exit 1; }
  sleep 2
done
tail -5 logs/ns3-scenario.log
curl -s -m 5 http://127.0.0.1:8080/ric/v1/get_all_e2nodes; echo

echo "== KPI monitor xApp (runner container, RMR 10.0.2.20:4560) =="
rm -rf ric/xApps/python/results
(cd ric && docker compose exec -T python_xapp_runner \
  python3 /opt/xApps/kpimon_xapp.py --rmr_port 4560 \
    --submgr_debug_url http://10.0.2.13:8080 \
    --out_dir /opt/xApps/results) > logs/kpimon-xapp.log 2>&1 &
XAPP_PID=$!

wait "$SCEN_PID"; echo "scenario exit: $?"
sleep 3; kill "$XAPP_PID" 2>/dev/null || true
tail -40 logs/kpimon-xapp.log
[ -f ric/xApps/python/results/kpi-monitor.csv ] && \
  cp ric/xApps/python/results/kpi-monitor.csv results/
echo "== results =="; cat results/kpi-monitor.csv
echo "Wireshark: sudo tshark -i any -Y e2ap   (kernel SCTP now, no decode-as needed)"
echo "RIC left running; stop with: (cd ric && docker compose down)"
