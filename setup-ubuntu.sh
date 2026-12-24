#!/usr/bin/env bash
# Build everything the zip does not contain, on Ubuntu:
#   1. ns3-mmWave v8.0 clone + this package's overlay (scenario + oran-interface)
#   2. libe2node.a, then the scenario binary
#   3. the two locally-built RIC images (rtmgr_sim, python_xapp_runner)
# Idempotent; safe to re-run. Usage: ./setup-ubuntu.sh [--install-deps]
set -euo pipefail
cd "$(dirname "$0")"; ROOT="$PWD"

if [ "${1:-}" = "--install-deps" ]; then
  sudo apt-get update
  sudo apt-get install -y git g++ cmake make python3 libsctp-dev \
    libboost-all-dev libeigen3-dev tshark curl
fi

# 1. ns3-mmWave v8.0 (ns-3.42) + overlay from this package.
if [ ! -d ns3-mmwave/.git ]; then
  git clone --branch v8.0 --depth 1 \
    https://github.com/nyuwireless-unipd/ns3-mmwave.git ns3-mmwave
fi
cp -r ns3-mmwave-overlay/contrib/oran-interface ns3-mmwave/contrib/
cp ns3-mmwave-overlay/scratch/kpi-monitor-scenario.cc ns3-mmwave/scratch/
# Upstream v8.0 headers use std::map without including it (newer libstdc++
# no longer pulls it in transitively). Add the include where it is missing.
grep -rl 'std::map' ns3-mmwave/src/lte/model/*.h ns3-mmwave/src/mmwave/model/*.h \
  | while read -r f; do
      grep -q '#include <map>' "$f" || sed -i '0,/#include/s//#include <map>\n#include/' "$f"
    done

# 2. E2 node library, then scenario (optimized, like the verified VM run).
make -C e2node -j"$(nproc)"
cd ns3-mmwave
./ns3 configure --disable-python --enable-examples -d optimized
./ns3 build kpi-monitor-scenario
cd "$ROOT"
BIN=ns3-mmwave/build/scratch/ns3.42-kpi-monitor-scenario-optimized
[ -x "$BIN" ] && echo "scenario built: $BIN"

# 3. RIC images that are built locally; the rest pull from O-RAN SC nexus.
cd ric
docker compose build rtmgr_sim python_xapp_runner
docker compose pull dbaas submgr e2term e2mgr
cd "$ROOT"
echo "SETUP DONE. Run: ./run-e2e-ubuntu.sh"
