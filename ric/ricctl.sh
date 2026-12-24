#!/bin/bash
# Control the m-release RIC compose stack on the Muse VM.
# Bridge networking is unavailable here (setns EPERM, no /dev/fuse), so this
# uses docker-compose.hostnet.yml + rootful Podman with vfs storage.
# Requires /etc/containers/containers.conf with:
#   [containers] keyring = false
#   [engine] cgroup_manager = "cgroupfs", events_logger = "file"
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$HOME/workspace/oran-kpimon"
PODMAN_ARGS="--storage-driver vfs --root $ROOT/containers-storage-vfs --runroot /run/containers/storage-vfs"
# shellcheck disable=SC2086
podman_vfs() { podman $PODMAN_ARGS "$@"; }
compose() {
  podman-compose --podman-args "$PODMAN_ARGS" -f docker-compose.hostnet.yml "$@"
}
compose_shim() {
  podman-compose --podman-args "$PODMAN_ARGS" \
    -f docker-compose.hostnet.yml -f docker-compose.shim.yml "$@"
}

case "${1:-status}" in
  build)
    # Sequential builds (VM memory is tight). Proxy + egress CA inherited.
    for svc in rtmgr_sim python_xapp_runner; do
      case "$svc" in
        rtmgr_sim) ctx=ric/images/rtmgr_sim ;;
        python_xapp_runner) ctx=ric/images/ric-plt-xapp-frame-py ;;
      esac
      echo "== building $svc:m-release"
      podman_vfs build --network host --isolation chroot \
        --volume "${SSL_CERT_FILE:-/etc/ssl/certs/ca-certificates.crt}:/tmp/egress-ca.crt:ro" \
        --build-arg SC_RIC_VERSION=m-release --build-arg EGRESS_CA_BUST="$(date +%s)" \
        --build-arg http_proxy --build-arg https_proxy \
        --build-arg HTTP_PROXY --build-arg HTTPS_PROXY \
        --build-arg no_proxy --build-arg NO_PROXY \
        -t "$svc:m-release" -f "$ctx/Dockerfile" "$ctx"
    done
    ;;
  up)
    # e2term excluded until the SCTP shim exists (see up-e2term).
    # Staged: e2mgr exits if dbaas is not accepting yet.
    compose up -d dbaas
    for i in $(seq 1 30); do
      python3 -c "import socket,sys; s=socket.socket(); s.settimeout(1); sys.exit(s.connect_ex(('127.0.0.1',6379)))" && break
      sleep 1
    done
    compose up -d --no-recreate rtmgr_sim submgr e2mgr python_xapp_runner
    ;;
  up-e2term)
    compose_shim up -d e2term
    ;;
  down)
    compose down || true
    ;;
  status|ps)
    podman_vfs ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}'
    ;;
  logs)
    shift; compose logs --tail=100 "$@"
    ;;
  check)
    echo "-- submgr debug 8080:";  curl -s -m 5 http://127.0.0.1:8080/ric/v1/get_all_e2nodes; echo
    echo "-- submgr subs 8088:";   curl -s -m 5 -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8088/ric/v1/subscriptions || true
    echo "-- e2mgr 3800:";         curl -s -m 5 -o /dev/null -w '%{http_code}\n' http://127.0.0.1:3800/v1/nodeb/nonexistent || true
    echo "-- rtmgr_sim 12020:";    curl -s -m 5 -o /dev/null -w '%{http_code}\n' http://127.0.0.1:12020/ric/v1/handles/ || true
    ;;
  *)
    echo "usage: $0 {build|up|up-e2term|down|status|logs [svc]|check}" >&2; exit 2;;
esac
