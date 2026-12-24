# Minimal OSC Near-RT RIC m-release via Compose (no k8s)

Scope: analysis only (no installs/pulls/builds). Base = `src/srsran-oran-sc-ric`
(i-release compose stack); target tags = `src/ric-plt-ric-dep/RECIPE_EXAMPLE/example_recipe_oran_m_release.yaml`.
All paths below relative to `~/workspace/oran-kpimon/src/` unless noted.

## 1. Minimal service set

Keep 6: `dbaas`, `rtmgr_sim`, `submgr`, `e2term`, `e2mgr`, `python_xapp_runner`.
Drop from compose: `appmgr` (docker-compose.yml:100-121) — it only does Helm
xApp onboarding; the Python xApp never registers with it (no appmgr reference
anywhere in `srsran-oran-sc-ric/xApps/python/`; see §5). Dropping it saves the
most RAM and removes the chartmuseum/helm dependency.
Omit from the m recipe entirely: a1mediator 3.2.3 (recipe:64-65), vespamgr
0.7.5 (:150-151), o1mediator 0.6.4 (:157-158), alarmmanager 0.5.17
(:164-165), influxdb (:171), jaegeradapter (:132), prometheus (:52-53), and
the real rtmgr 0.9.7 (:138-139) — keep `rtmgr_sim` + static seed routes
instead (srsran README.md:47: real rtmgr expects k8s/Helm; static table is
the supported compose path, README.md:49).

Why each kept service is load-bearing:
- dbaas (Redis/SDL): submgr subscription DB + RNIB (submgr.yaml:13-18).
- rtmgr_sim: HTTP handle API e2mgr/submgr POST routes to
  (e2mgr.yaml:8-9 `http://10.0.2.15:12020/ric/v1/handles/`, submgr.yaml:9-12).
  It does not distribute routes; the static `routes.rtg` seed in every
  container is what actually delivers RMR messages.
- e2mgr: E2 setup/keepalive handling, RNIB writer, node query API (§6).
- e2term: SCTP/E2AP termination toward ns-3.
- submgr: REST subscription API → RIC_SUB_REQ over RMR.
- python_xapp_runner: rewritten KPI monitor xApp host.

## 2. Image tags: .env (i) → m recipe

Edit `srsran-oran-sc-ric/.env`:
| var | i (.env) | m | recipe ref |
|---|---|---|---|
| SC_RIC_VERSION | i-release (.env:2) | `m-release` | branch name, drives rtmgr_sim + xapp-frame builds |
| E2TERM_VER | 6.0.4 (.env:15) | **6.0.8** | recipe:115-116 |
| E2MGR_VER | 6.0.4 (.env:21) | **6.0.8** | recipe:100-101 |
| DBAAS_VER | 0.6.4 (.env:26) | **0.6.5** | recipe:90-91 |
| SUBMGR_VER | 0.10.1 (.env:36) | **0.10.4** | recipe:144-145 |
| APPMGR_VER | 0.5.7 (.env:41) | 0.5.10 — moot if dropped | recipe:79-80 |

Notes:
- Recipe tags are newer than the source trees' own release files
  (ric-plt-submgr/container-tag.yaml says 0.10.3; ric-plt-e2/releases/
  container-release-ric-plt-e2.yaml says 6.0.7) — CVE-fix retags; trust the
  recipe. Registry unchanged: `nexus3.o-ran-sc.org:10002/o-ran-sc/...`
  (already in docker-compose.yml image lines).
- Fix .env:32-33 while editing: `DBAAS_SERVICE_HOST=${DBAAS_IP}` and the
  typo `DBAAS_SERCE_PORT` (should be `DBAAS_SERVICE_PORT`). Compose
  `env_file` does not reliably expand `${...}`, so hardcode literals:
  `DBAAS_SERVICE_HOST=10.0.2.12`, `DBAAS_SERVICE_PORT=6379`,
  `DBAAS_PORT_6379_TCP_ADDR=10.0.2.12`, `DBAAS_PORT_6379_TCP_PORT=6379`.
  SDL clients (e2mgr RNIB writer, submgr) read these k8s-style env names;
  submgr also has db.host in its yaml (submgr.yaml:15) but e2mgr has no
  db section in e2mgr.yaml, so it depends on the env form.

## 3. Locally built images: branch handling (the trap)

### rtmgr_sim — OK by .env alone
docker-compose.yml:17-21 passes `args: SC_RIC_VERSION: ${SC_RIC_VERSION}`;
ric/images/rtmgr_sim/Dockerfile:7 `ARG SC_RIC_VERSION=i-release` is just the
default, :10 clones `ric-plt-e2mgr --branch ${SC_RIC_VERSION}` and copies
`tools/RoutingManagerSimulator/*` (:13), `go build main.go` (:15), runtime
`ubuntu:16.04` (:17).
⚠️ UNVERIFIED: `ric-plt-e2mgr` is not cloned locally, so existence of its
`m-release` branch and of `tools/RoutingManagerSimulator/main.go` on it, and
whether `go build main.go` still works with the old
`bldr-ubuntu20-c-go:1.1.1` builder (Dockerfile:1) if upstream added go.mod
deps, must be checked at build time. Fallback if broken: keep rtmgr_sim on
i-release — it is a dumb handle-store, version skew vs m platform is
harmless because real routing is the static seed table.

### python_xapp_runner — .env alone does NOT upgrade it
docker-compose.yml:149-154 build block has **no `args:`**, so
ric/images/ric-plt-xapp-frame-py/Dockerfile:46 `ARG SC_RIC_VERSION=i-release`
wins and :47 clones xapp-frame-py **i-release** even after .env says
m-release (image would just be mis-tagged `python_xapp_runner:m-release`,
compose:152). Required compose change:
```yaml
    build:
      context: ./ric/images/ric-plt-xapp-frame-py
      dockerfile: ./Dockerfile
      args:
        SC_RIC_VERSION: ${SC_RIC_VERSION}
```
Verified against local m-release tree (`ric-plt-xapp-frame-py`, 611c03c):
- RMR 4.9.4 / E2AP lib 1.1.0 pins in Dockerfile:8,16,28-29 still match
  m tree `rmr-version.yaml` (4.9.4) and `e2ap-version.yaml` (1.1.0). No bump.
- The srsRAN patch (ric/images/ric-plt-xapp-frame-py/ric-plt-xapp-frame-py.patch,
  applied Dockerfile:51-52) is still needed: m
  `ricxappframe/subsclient/models/action_definition.py` `to_dict()` still
  lacks the attribute_map key remap the patch adds. Hunk context may have
  drifted — confirm `git apply` succeeds in build; if it fails, rebase patch
  (same +4 lines in each subsclient model).
- setup.py:40,49: `protobuf<3.21.0`, `python_requires>=3.7` — python:3.8-slim
  (Dockerfile:1,23) still satisfies; but 3.8 is EOL and pip deps
  (Dockerfile:38) are unpinned → build reproducibility risk, not a blocker.
  Prefer building from the already-cloned local tree (bind-mount option is
  stubbed at compose:172-175) or pin commit, to avoid network clone drift.

## 4. Compose/config changes beyond tags

1. Remove `appmgr` service (above). Nothing references 10.0.2.14 except
   routes.rtg has no appmgr entries — safe.
2. submgr command: m image has `ENTRYPOINT ["/submgr"]`
   (ric-plt-submgr/Dockerfile, final stage; binary COPYed to `/`,
   config default `ENV CFG_FILE=/opt/config/submgr-config.yaml`).
   Compose `command: ./submgr -f $${CFG_FILE}` (docker-compose.yml:58)
   becomes argv to /submgr, which ignores args (cmd/submgr.go:25-28, no flag
   parsing; config comes from CFG_FILE env via xapp-frame). Harmless but
   delete the command line for clarity; keep CFG_FILE/RMR_SEED_RT env +
   volume targets (compose:51-52,60-63) — they match image defaults.
   ⚠️ Same check needed for e2mgr/dbaas images after pull
   (`docker image inspect` Entrypoint/Cmd/WorkingDir): e2mgr compose
   `command: ./main -port=3800 -f ...` (compose:135) and dbaas
   `command: redis-server --loadmodule ...` (compose:8) assume no/compatible
   entrypoint. e2mgr source not cloned locally → unverified for 6.0.8.
3. e2term: keep compose `command: ./e2 -p config -f config.conf`
   (compose:86). It overrides the m image CMD `startup.sh`
   (ric-plt-e2/RIC-E2-TERMINATION/Dockerfile final lines), whose sed
   rewriting of local-ip/external-fqdn from k8s service env would not work
   here; bind-mounted e2term.conf already has local-ip=10.0.2.10
   (ric/configs/e2term.conf:6), sctp-port=36421 (:12), nano=38000 (:1),
   pod_name=POD_NAME (:11, env set compose:82). Config keys unchanged in m
   (sctpThread.cpp:467,475,484,492 reads local-ip/sctp-port/external-fqdn/
   pod_name). RMR_SEED_RT=/opt/e2/dockerRouter.txt (compose:84) overrides
   image default; volume target matches.
4. Add `RMR_RTG_SVC=` (empty) to submgr/e2mgr/e2term too, like
   python_xapp_runner (compose:163), so no component tries to fetch routes
   from a nonexistent rtmgr DNS name and seed tables stay authoritative.
   (i-stack works without it; this is determinism, low risk.)
5. Keep subnet/IPs exactly as-is. They are hardcoded in four places that
   must move together: compose network subnet (docker-compose.yml:187,
   note .env RIC_SUBNET is unused by compose), ric/configs/* (all IPs),
   routes.rtg, and xAppBase.py:28,33 (10.0.2.20, submgr 10.0.2.13).
   `create_ric_config_files.sh` regenerates configs from .env but its
   routes table (:27) has only `12050|...:4560` whereas checked-in
   routes.rtg:16 fans RIC_INDICATION out to 4560;4561;4562 (multi-xApp).
   Do not regenerate blindly; if regenerating, re-add fan-out or keep
   single xApp on 4560. First check 10.0.2.0/24 doesn't collide with the
   VM's own routes (host NAT) before `up`.
6. Optional but recommended for host-side debugging: publish loopback-only
   `127.0.0.1:3800:3800` (e2mgr HTTP) and `127.0.0.1:8080:8080` (submgr
   debug REST) — see §6. Not required if querying via `compose exec`.
7. Memory: add `mem_limit` per service if VM pressure demands; Go services
   + redis + e2term are each small. `depends_on` only submgr→dbaas
   (compose:43-44); others retry internally (submgr dbRetryForever,
   submgr.yaml:28; e2mgr maxRnibConnectionAttempts e2mgr.yaml:12).

### Ports/IPs map (ric_network 10.0.2.0/24, gateway 10.0.2.1)
| svc | IP | RMR (TCP) | other |
|---|---|---|---|
| e2term | 10.0.2.10 | 38000 (nano, e2term.conf:1) | **SCTP 36421** (e2term.conf:12) |
| e2mgr | 10.0.2.11 | 3801 (e2mgr.yaml:6) | HTTP 3800 (e2mgr.yaml:4) |
| dbaas | 10.0.2.12 | — | Redis 6379 |
| submgr | 10.0.2.13 | 4560 (submgr.yaml:6) | HTTP 8080 debug (submgr.yaml:2), **8088 subscription REST** (§5) |
| rtmgr_sim | 10.0.2.15 | — (seed only) | HTTP 12020 (rtmgr.yaml:2) |
| python_xapp_runner | 10.0.2.20 | 4560 (xAppBase.py:25) | HTTP 8090 callback (xAppBase.py:24) |
RMR_SRC_ID is bare IP for every service (compose env), port from bind.
routes.rtg message types: 1080/1100/1102/12001→e2mgr:3801;
1090/1101/12002/12003/12010/12020/12040→e2term:38000;
12011/12012/12021/12022→submgr:4560; 12050→xapp:4560(+4561,4562);
12041/12042→xapp:4560 (routes.rtg:2-19).

## 5. How the Python xApp registers/subscribes (no appmgr)

There is no platform registration handshake. Identity = subscription
client endpoint. Flow in `xApps/python/lib/xAppBase.py`:
1. RMR init on port 4560, wait ready (:52-56); seed route file from
   RMR_SEED_RT, RMR_RTG_SVC empty (compose:162-163).
2. Subscriber client to `http://10.0.2.13:8088/ric/v1` (:33) — submgr's
   xapp-frame-go Subscription REST listener (ric-plt-submgr
   pkg/control/control.go:203-210 `xapp.Subscription.Listen(...)`; port
   8088 confirmed by ut_messaging_test.go:2856). Distinct from submgr
   local.host :8080 (submgr.yaml:2) which serves metrics/debug routes
   (control.go:168-191).
3. HTTP callback server on 0.0.0.0:8090 (:63-67), handler for
   `/ric/v1/subscriptions/response` (xapp-frame-py xapp_subscribe.py:50).
4. subscribe() (:97-123): builds SubscriptionParams(None, endpoint
   (10.0.2.20, 8090, 4560) :60, **meid=e2_node_id**, ran_function_id, None,
   [SubscriptionDetail(xapp_event_instance_id=1234, event_trigger bytes,
   [ActionToBeSetup(1,"report",action_def bytes)])]) and POSTs via
   subscriber.Subscribe (:111). Synchronous response carries SubscriptionId
   (:114-116); async callback POSTs SubscriptionId→E2EventInstanceId
   mapping (:86-95), which is the sub_id stamped on RIC indications.
5. Indications arrive by RMR mtype 12050 directly e2term→xApp (:158-183),
   meid = E2 node inventory name (:159), dispatched by subscription id;
   unknown sub_id silently dropped (:168-171) — with routes.rtg fan-out,
   every xApp sees every indication and filters this way (README.md:49).
   Control ACK/failure mtypes 12041/12042 (:184-187); control requests
   sent with rmr_send mtype 12040, meid set (:137-146), routed by seed
   table to e2term.
Implication for rewritten KPI monitor: keep this exact contract (or reuse
xAppBase); startup order = ns-3 E2 setup first (node must exist in RNIB,
submgr checkE2State=true submgr.yaml:25), then subscribe; retry subscribe
until success instead of assuming node present.

## 6. E2 node ID: formation + query

Formation is by e2term from E2 Setup GlobalE2node-ID
(ric-plt-e2/RIC-E2-TERMINATION/BuildRunName.h:121-214):
- gNB (no CU-UP/DU id, or both): `gnb_<MCC>_<MNC>_<gnbIdHex>`
- gNB CU-UP only: `gnbc_..._<cuUpIdHex>`; DU only: `gnbd_..._<duIdHex>`
  (:128-146; suffix hex appended :107-115)
- en-gNB: `en_gnb_...`, ng-eNB: `ng_enB_macro_/shortmacro_/longmacro_...`,
  eNB: `enB_macro_/home_/shortmacro_/longmacro_...` (:150-214)
- PLMN: MCC 3 digits, MNC 3 digits with 2-digit MNC zero-padded `0xx`
  (translatePlmnId :37-57). gNB ID: hex, 2 chars per byte of the BIT
  STRING, leading-zero nibbles preserved (:86-102) — so ID length depends
  on encoded byte length. Example in tree: `gnbd_001_001_00019b_0`
  (kpm_mon_xapp.py:103 default) = PLMN 001/01, gNB id bytes 00 01 9b, DU 0.
  ⚠️ ns-3/e2sim side must agree on PLMN + gNB-ID bit length or the xApp
  will subscribe to a nonexistent meid. Also e2mgr.yaml:18-21 globalRicId
  MCC 001/MNC 01 (recipe k8s default is 310/411, recipe:102-105) — keep
  001/01 to match test PLMN.
Query options (don't hardcode; poll one of these):
- submgr debug: `GET http://10.0.2.13:8080/ric/v1/get_all_e2nodes`
  (control.go:175-176 route, debug_rest_if.go:86-95 handler). Also
  `/ric/v1/get_all_xapps`, `/ric/v1/restsubscriptions` (control.go:172,180).
- e2mgr: `GET http://10.0.2.11:3800/v1/nodeb/{inventoryName}` returns
  node + RAN functions (used by ric-app-kpimon-go/control/control.go:168,
  225, 270, 998). List endpoint not evidenced in cloned code — use
  submgr get_all_e2nodes for discovery, e2mgr for per-node detail.
- RNIB/SDL directly: kpimon-go uses xapp.Rnib.GetListGnbIds()/
  GetListEnbIds() → InventoryName (control.go:90-115); Python frame has
  nodeb-rnib/ but srsRAN xApp doesn't use it (TODO at kpm_mon_xapp.py:111).
  For the rewrite, polling submgr get_all_e2nodes from the runner (or
  host via published 8080) is the simplest robust discovery.

## 7. SCTP exposure to host ns-3 process

Preferred (same VM, rootful Docker): **no port publishing**. Host process
connects straight to container IP `10.0.2.10:36421` over the docker bridge
(host has route to 10.0.2.0/24 via bridge gateway 10.0.2.1). This is the
srsRAN default pattern: gNB `addr: 10.0.2.10, bind_addr: 10.0.2.1, port:
36421` (e2-agents/srsRAN/gnb_zmq.yaml:81-83). ns-3/e2sim should bind
10.0.2.1 (or wildcard) and target 10.0.2.10:36421; e2term advertises
local-ip=10.0.2.10 in SCTP INIT-ACK, consistent with that path. Capture
for Wireshark on the bridge interface (README.md:246-250, filter `e2ap`,
Wireshark ≥4.0.7).
Alternative: uncomment compose:76-77 `ports: ["36421:36421/sctp"]` and
point ns-3 at host IP:36421 (README.md:253-272). Works with rootful
Docker (iptables SCTP DNAT; kernel sctp module must be loadable in VM).
Caveats: SCTP multihoming + NAT can break if e2sim binds a specific
non-host IP; prefer direct bridge route.
Podman: use **rootful** podman + podman-compose. Rootless is a blocker:
rootless netns (pasta/slirp4netns) forwards TCP/UDP only — no SCTP port
publishing, and host ns-3 cannot route to 10.0.2.10 inside the rootless
namespace. Rootful podman bridge + static IPs behaves like Docker;
add `:z` to bind mounts if SELinux enforcing (not on Ubuntu VM).
Avoid `network_mode: host` for e2term: breaks static IP/RMR_SRC_ID/
routes.rtg addressing unless 10.0.2.10 alias added to host and all peers
still route to it — no benefit over bridge.

## 8. Blockers / verify-at-runtime list
1. ric-plt-e2mgr not cloned: m-release branch + RoutingManagerSimulator
   path + go build with old builder unverified (§3); e2mgr 6.0.8 image
   entrypoint vs compose command unverified (§4.2). Inspect after pull.
2. xapp-frame-py patch apply on m-release (§3) — likely fine, confirm in build.
3. Nexus registry reachability + SCTP kernel module in VM; 10.0.2.0/24
   collision check.
4. Rootless Podman = no SCTP path (§7). Docker or rootful Podman required.
5. Submgr m adds rate limiter (control.go:92-93,145-159) with defaults
   from ReadRateLimiterConfig — config file has no rate-limit keys;
   assumed disabled/permissive by default, watch for 429s on subscribe/
   debug polling; don't poll get_all_e2nodes aggressively.
6. e2term/submgr/e2mgr config schemas otherwise unchanged i→m for the
   keys used here (submgr m config/submgr-config.yaml vs ric/configs/
   submgr.yaml: same keys incl. checkE2IEOrder:1; only host/db/rtmgr
   values differ, already set for compose).
