#!/usr/bin/env bash
# Preflight for running the m-release RIC + ns3-mmWave KPI monitor on a
# normal Ubuntu host (kernel SCTP + Docker bridge), unlike the Muse VM
# variant (podman vfs + hostnet + usrsctp shim). Read-only: changes nothing.
set -u
fail=0
ok()   { echo "OK   $*"; }
warn() { echo "WARN $*"; }
bad()  { echo "FAIL $*"; fail=1; }

echo "== host =="
uname -srm
[ -r /etc/os-release ] && . /etc/os-release && echo "${PRETTY_NAME:-unknown}"
echo "cores: $(nproc)   RAM: $(free -h | awk '/^Mem:/{print $2}')   disk free here: $(df -h . | awk 'NR==2{print $4}')"
[ "$(nproc)" -ge 4 ] && ok ">=4 cores" || warn "under 4 cores; ns-3 build will be slow"
free -g | awk '/^Mem:/{exit !($2>=8)}' && ok ">=8 GB RAM" || warn "under 8 GB RAM; build with -j2"

echo "== kernel SCTP (E2 needs it; the VM shim is not used here) =="
if python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_SCTP)" 2>/dev/null; then
  ok "kernel SCTP socket opens"
else
  bad "kernel SCTP unavailable: try 'sudo modprobe sctp' / install linux-modules-extra-\$(uname -r)"
fi

echo "== docker =="
if command -v docker >/dev/null; then
  docker --version
  docker compose version >/dev/null 2>&1 && ok "docker compose plugin" || bad "docker compose plugin missing"
  docker info >/dev/null 2>&1 && ok "docker daemon reachable" || bad "docker daemon not reachable (group/permission?)"
else
  bad "docker not installed"
fi

echo "== build tools =="
for t in git g++ cmake make python3 tshark; do
  command -v "$t" >/dev/null && ok "$t" || warn "$t missing (setup-ubuntu.sh --install-deps)"
done
[ -f /usr/include/netinet/sctp.h ] && ok "libsctp headers" || warn "libsctp-dev missing"

echo "== ports the bridge stack publishes on 127.0.0.1 =="
for p in 3800 8080 8088; do
  ss -ltn 2>/dev/null | grep -q ":$p " && warn "port $p already in use" || ok "port $p free"
done

echo "== Muse Code (installed Dec 23; PATH was unconfirmed) =="
if [ -x "$HOME/.local/bin/muse" ]; then
  ok "~/.local/bin/muse exists"
  case ":$PATH:" in *":$HOME/.local/bin:"*) ok "~/.local/bin is on PATH";; *) warn "~/.local/bin not on PATH: the Qt MusE at /usr/bin/muse wins. Fix: export PATH=\"\$HOME/.local/bin:\$PATH\"";; esac
else
  warn "~/.local/bin/muse not found on this host"
fi

[ "$fail" = 0 ] && echo "PREFLIGHT: ready for ./setup-ubuntu.sh" || echo "PREFLIGHT: fix FAIL items first"
exit "$fail"
