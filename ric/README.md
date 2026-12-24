# Near-RT RIC m-release — minimal compose stack

O-RAN SC Near-RT RIC **m-release** (e2term/e2mgr `6.0.8`, submgr `0.10.4`,
dbaas `0.6.5`; tags from `ric-plt-ric-dep` m-release recipe), based on the
srsRAN `oran-sc-ric` i-release compose stack. Analysis: `../notes/ric-m-release.md`.

Services (appmgr dropped — Helm onboarding only, unused by the Python xApp):
`dbaas`, `rtmgr_sim`, `submgr`, `e2term`, `e2mgr`, `python_xapp_runner`.

## Two networking modes

| File | Mode | Where |
|---|---|---|
| `docker-compose.yml` | bridge `10.0.2.0/24`, static IPs, loopback-published 3800/8080/8088 | normal Docker / rootful Podman host with kernel SCTP |
| `docker-compose.hostnet.yml` | host networking, all services on `127.0.0.1` distinguished by port, configs in `ric/configs-hostnet/` | **this Muse VM** (bridge netns creation fails: setns EPERM, no CAP_NET_ADMIN, no `/dev/fuse`) |

Hostnet port map: dbaas 6379 · rtmgr_sim 12020 · submgr RMR 4560, debug REST
8080, subscription REST 8088 · e2mgr HTTP 3800, RMR 3801 · e2term RMR 38000,
SCTP 36421 · python xApp RMR 4562 (kpm_mon default), HTTP callback 8090.
RMR seed routes: `ric/configs-hostnet/routes.rtg` (indications/control-ack →
`127.0.0.1:4562`). `xApps/python/lib/xAppBase.py` reads `XAPP_IP` /
`SUB_MGR_URI` from env (defaults remain the bridge values).

## Muse VM runtime prerequisites

Rootful Podman 4.9.3 + podman-compose, **vfs** storage (overlay needs
fuse-overlayfs/`/dev/fuse`, absent here) and keyring disabled (crun keyring
creation is seccomp-blocked):

```ini
# /etc/containers/containers.conf
[containers]
keyring = false
[engine]
cgroup_manager = "cgroupfs"
events_logger = "file"
```

Storage root: `~/workspace/oran-kpimon/containers-storage-vfs`
(the pre-pulled platform images were transferred there from the overlay
graphroot `../containers-storage` via `podman save`/`load`).
Note: system packages and `/etc/containers/` do not survive a VM restart —
reinstall podman/podman-compose and recreate `containers.conf` if gone.
`ricctl.sh` encapsulates all of the flags below.

## Commands (this VM)

```bash
cd ~/workspace/oran-kpimon/ric
./ricctl.sh build       # rtmgr_sim:m-release + python_xapp_runner:m-release (sequential)
./ricctl.sh up          # dbaas rtmgr_sim submgr e2mgr python_xapp_runner (not e2term)
./ricctl.sh status
./ricctl.sh check       # curl submgr 8080/8088, e2mgr 3800, rtmgr_sim 12020
./ricctl.sh logs submgr
./ricctl.sh down
```

Builds run with `--network host --isolation chroot`, inherit the proxy env as
build-args, and mount the egress CA at `/tmp/egress-ca.crt` (Dockerfiles add
it to the trust store only if present; the xApp runner removes it again from
the final image). `SC_RIC_VERSION=m-release` is passed to both builds — the
xApp runner Dockerfile previously defaulted to i-release because compose had
no `args:` for it.

## e2term + SCTP shim

The kernel has no SCTP, so e2term cannot listen until the usrsctp shim
(separate work) is injected. `docker-compose.shim.yml` is ready:

```bash
./ricctl.sh up-e2term   # = compose hostnet + shim override, up -d e2term
```

Exact mounts/env it applies:

- `../sctp-shim/libsctp_shim.so` → `/opt/sctp-shim/libsctp_shim.so:ro`
- `/usr/lib/x86_64-linux-gnu/libusrsctp.so.2.0.0` → `/opt/sctp-shim/libusrsctp.so.2:ro`
- `LD_PRELOAD=/opt/sctp-shim/libsctp_shim.so`
- `LD_LIBRARY_PATH=/opt/sctp-shim:/usr/local/lib`

e2term image is Ubuntu 22.04 / glibc 2.35; host `libusrsctp.so.2` needs
GLIBC ≤ 2.34 so it loads, but **build the shim against glibc ≤ 2.35**
(e.g. in an `ubuntu:22.04` container). With the shim, E2AP listens on
`127.0.0.1:36421` (usrsctp UDP encapsulation) in hostnet mode, or
`10.0.2.10:36421` in bridge mode.

## Endpoints for the xApp / ns-3 side (hostnet)

- Subscribe: `POST http://127.0.0.1:8088/ric/v1/subscriptions` (via xAppBase)
- Discover E2 nodes: `GET http://127.0.0.1:8080/ric/v1/get_all_e2nodes`
- E2 node detail: `GET http://127.0.0.1:3800/v1/nodeb/{inventoryName}`
- xApp shell: `podman … exec -it python_xapp_runner bash`, code at `/opt/xApps`
  (bind-mounted from `./xApps/python`), run e.g. `python3 kpm_mon_xapp.py`
  (defaults: RMR 4562, HTTP 8090 — matching hostnet routes).

## Logs

Build/up logs: `../logs/ric-*.log`.

## Verified 2026-12-23 (hostnet, this VM)

`dbaas`, `rtmgr_sim`, `submgr`, `e2mgr`, `python_xapp_runner` up;
`e2term` intentionally not started (no SCTP/shim yet).
- submgr: RMR ready on 4560, `Serving xapp framework at http://[::]:8088`;
  `GET 127.0.0.1:8080/ric/v1/get_all_e2nodes` → `null` (no E2 nodes yet),
  `GET 127.0.0.1:8088/ric/v1/subscriptions` → 200.
- e2mgr: HTTP 3800 (`/v1/nodeb/<unknown>` → 404 JSON), RMR 3801.
- rtmgr_sim: 12020. dbaas: redis 6379, exstrings module loaded.
- xApp probe (one-off container, `logs/ric-xapp-probe.log`): xAppBase RMR
  ready on 4562, endpoint 127.0.0.1:8090/4562, submgr reachable.
- Builds: `rtmgr_sim:m-release` (ric-plt-e2mgr m-release branch +
  RoutingManagerSimulator, go build OK) and `python_xapp_runner:m-release`
  (xapp-frame-py m-release, srsRAN patch applies, protobuf 3.20.3).

Deviations forced by this VM: host networking instead of bridge; vfs
storage; dbaas `entrypoint: ["redis-server"]` (image entrypoint's su-exec
spins at ~90% CPU here); e2mgr RNIB retry raised to 60×1s; staged `up`
(dbaas first). `podman exec` into running containers fails here
(crun cgroup.freeze) — use a one-off `podman run --rm --network host`
container from the same image, or host-side curl, instead.

## Verified hostnet addressing (2026-12-24)

Distinct loopback IPs per service (e2term .10, e2mgr .11, dbaas .12, submgr .13, rtmgr_sim .15, xApp .20) as RMR_SRC_ID + route endpoints, distinct RMR_CTL_PORT 14561-14565, e2mgr top-level `loglevel: 4`. SCTP endpoint stays 127.0.0.1:36421. End-to-end verified via ../run-e2e.sh.
