# Running this on your Ubuntu server

The zip delivered 2026-12-24 was verified on the Muse VM, and its
`run-e2e.sh` / `ric/ricctl.sh` are VM-specific: podman with vfs storage,
host networking, hardcoded `~/workspace/oran-kpimon`, and the usrsctp
LD_PRELOAD shim (the VM kernel has no SCTP). The zip also contains only
the ns3-mmWave overlay, not a built scenario. On Ubuntu those scripts
would fail even though the README said "drop the shim and use bridge".

These three scripts are the Ubuntu path (Docker bridge + kernel SCTP):

```bash
./preflight-ubuntu.sh          # read-only checks: SCTP, docker, ports, deps, Muse Code PATH
./setup-ubuntu.sh --install-deps   # apt deps, clone ns3-mmWave v8.0, apply overlay, build
./run-e2e-ubuntu.sh            # RIC up, scenario, xApp, CSV in results/
```

Differences from the VM run, and why:
- E2: host scenario -> e2term bridge IP `10.0.2.10:36421`, kernel SCTP,
  no shim, no LD_PRELOAD. Wireshark: `sudo tshark -i any -Y e2ap`
  (no UDP decode-as needed anymore).
- `--localIp=0.0.0.0`: bind any local address; empty value is invalid in ns-3 cmdline parsing (found on hsnl 2026-12-24).
  bridge gateway; empty skips the bind and lets the kernel pick the
  source address on the route to 10.0.2.10.
- xApp runs via `docker compose exec` in the `python_xapp_runner`
  container at its bridge IP `10.0.2.20`, RMR port 4560 (the bridge
  `routes.rtg` sends RIC_INDICATION to 4560/4561/4562), submgr debug at
  `http://10.0.2.13:8080`.
- Setup clones ns3-mmWave v8.0, copies `ns3-mmwave-overlay/` in, adds the
  missing `#include <map>` to upstream headers that use `std::map`, builds
  `libe2node.a`, then `./ns3 configure --disable-python --enable-examples
  -d optimized && ./ns3 build kpi-monitor-scenario`, and builds/pulls the
  RIC images.

Honest status: syntax-checked and written against the verified VM run's
configs, but not yet executed on a real Ubuntu host — that first run is
yours (or Muse Code's, once its PATH check in preflight passes).
If a step fails, the logs land in `logs/`; send me the tail and I will fix
the script rather than you debugging it by hand.
