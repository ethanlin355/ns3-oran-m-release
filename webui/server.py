#!/usr/bin/env python3
"""Liquid-glass WebUI backend for the m-release RIC + ns3-mmWave KPI monitor.

Python stdlib only. Data path:
  KPI monitor xApp --POST /api/ingest--> this server --SSE /api/stream--> browser
Fallback: --jsonl PATH tails the xApp JSONL output file.
RC control: browser POST /api/control {dedicated_prb} queues a command;
the xApp polls GET /api/control/next and sends E2SM-RC Style 2 Action 6.
Status: polls submgr debug REST for connected E2 nodes.
"""
import argparse, json, os, shutil, signal, subprocess, threading, time, urllib.request
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
LOCK = threading.Lock()
STATE = {
    "latest": {},          # ue_id -> record
    "history": {},         # ue_id -> deque of records
    "events": deque(maxlen=200),
    "indications": 0,
    "e2_nodes": [],
    "ric_ok": False,
    "last_ingest": 0,
    "control_queue": deque(),
    "control_last": None,
}
SUBSCRIBERS = set()


def broadcast(obj):
    msg = f"data: {json.dumps(obj)}\n\n".encode()
    dead = []
    for q in list(SUBSCRIBERS):
        try:
            q.append(msg)
        except Exception:
            dead.append(q)
    for q in dead:
        SUBSCRIBERS.discard(q)


def add_event(text, kind="info"):
    ev = {"t": time.strftime("%H:%M:%S"), "kind": kind, "text": text}
    with LOCK:
        STATE["events"].append(ev)
    broadcast({"type": "event", "event": ev})


def ingest_record(rec):
    ue = str(rec.get("ue_id"))
    with LOCK:
        STATE["latest"][ue] = rec
        STATE["history"].setdefault(ue, deque(maxlen=300)).append(rec)
        STATE["last_ingest"] = time.time()
    broadcast({"type": "kpi", "record": rec})


def snapshot():
    with LOCK:
        return {
            "latest": STATE["latest"],
            "history": {k: list(v) for k, v in STATE["history"].items()},
            "events": list(STATE["events"]),
            "indications": STATE["indications"],
            "e2_nodes": STATE["e2_nodes"],
            "ric_ok": STATE["ric_ok"],
            "live": time.time() - STATE["last_ingest"] < 5,
            "control_last": STATE["control_last"],
            "sim": sim_snapshot(),
        }


def poll_ric(url):
    while True:
        try:
            with urllib.request.urlopen(
                    url.rstrip("/") + "/ric/v1/get_all_e2nodes", timeout=3) as r:
                data = json.loads(r.read().decode())
            nodes = data if isinstance(data, list) else []
            names = [n if isinstance(n, str) else
                     n.get("inventoryName") or n.get("name") or str(n)
                     for n in nodes]
            with LOCK:
                changed = names != STATE["e2_nodes"]
                STATE["e2_nodes"] = names
                STATE["ric_ok"] = True
            if changed and names:
                add_event(f"E2 node connected: {', '.join(names)}", "ric")
            broadcast({"type": "status", "e2_nodes": names, "ric_ok": True})
        except Exception:
            with LOCK:
                STATE["ric_ok"] = False
            broadcast({"type": "status", "e2_nodes": STATE["e2_nodes"],
                       "ric_ok": False})
        time.sleep(3)


def tail_jsonl(path):
    pos = 0
    while True:
        try:
            if os.path.getsize(path) < pos:
                pos = 0
            with open(path) as fh:
                fh.seek(pos)
                while True:
                    line = fh.readline()
                    if not line:
                        break
                    pos = fh.tell()
                    line = line.strip()
                    if line:
                        try:
                            ingest_record(json.loads(line))
                        except Exception:
                            pass
        except Exception:
            pass
        time.sleep(0.5)


# ---------------- simulation lifecycle ----------------
ROOT = os.path.dirname(HERE)
PRESETS = {
    "single-ue": {"label": "Single UE", "desc": "1 mmWave gNB, 1 static UE at 60 m. Baseline KPI check.",
                  "params": {"numGnbs": 1, "numUes": 1, "movingUes": False,
                             "ueDistance": 60, "simTime": 20, "reportPeriod": 1}},
    "scenario-zero": {"label": "Scenario Zero", "desc": "ns-O-RAN Scenario Zero: 1 LTE eNB + 4 mmWave gNBs, 12 moving UEs.",
                      "params": {"numGnbs": 4, "numUes": 12, "movingUes": True,
                                 "ueDistance": 60, "simTime": 20, "reportPeriod": 1}},
    "custom": {"label": "Custom", "desc": "Your own gNB/UE counts, mobility, distance and duration.",
               "params": {"numGnbs": 2, "numUes": 6, "movingUes": True,
                          "ueDistance": 80, "simTime": 30, "reportPeriod": 1}},
}
RANGES = {"numGnbs": (1, 9), "numUes": (1, 36), "ueDistance": (10, 500),
          "simTime": (5, 300), "reportPeriod": (0.1, 10)}
SIM = {"state": "idle", "preset": None, "params": None, "started_at": None,
       "message": "", "env": None, "summary": None}
SIM_LOCK = threading.Lock()
SIM_PROCS = {}
LAST_DISCONNECT = [0.0]
CFG = {"env": "auto", "port": 8089, "webui_host_for_xapp": ""}


def detect_env():
    if CFG["env"] != "auto":
        return CFG["env"]
    if shutil.which("docker"):
        return "ubuntu"
    return "vm"


def sim_snapshot():
    with SIM_LOCK:
        d = dict(SIM)
    d["elapsed"] = round(time.time() - d["started_at"], 1) if d["started_at"] else 0
    d["presets"] = PRESETS
    return d


def set_sim(state, message=""):
    with SIM_LOCK:
        SIM["state"] = state
        SIM["message"] = message
    broadcast({"type": "sim", "sim": sim_snapshot()})
    if message:
        add_event(message, "sim")


def validate_params(raw):
    out = {}
    for k, (lo, hi) in RANGES.items():
        v = raw.get(k)
        if v is None:
            raise ValueError(f"missing {k}")
        v = float(v)
        if not (lo <= v <= hi):
            raise ValueError(f"{k} must be {lo}..{hi}")
        out[k] = int(v) if k in ("numGnbs", "numUes") else v
    out["movingUes"] = bool(raw.get("movingUes", False))
    return out


def run_cmd(argv, timeout=180, env=None):
    add_event("$ " + " ".join(argv), "sim")
    r = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True,
                       timeout=timeout, env=env)
    tail = (r.stdout + r.stderr).strip().splitlines()[-3:]
    for line in tail:
        add_event(line[:200], "sim")
    return r.returncode


def wait_http(url, timeout=90):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                if r.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(2)
    return False


def tail_log(path, kind, stop_flag):
    keys = ("E2Setup", "RIC Indication", "subscription", "Subscription",
            "control", "Control", "error", "Error", "failed", "exit",
            "connected", "gnb_", "indication_count", "ACK", "FAILURE")
    pos = 0
    while not stop_flag[0]:
        try:
            with open(path, errors="replace") as fh:
                fh.seek(pos)
                for line in fh:
                    pos = fh.tell()
                    line = line.strip()
                    if line and any(k in line for k in keys):
                        add_event(line[:220], kind)
        except Exception:
            pass
        time.sleep(0.5)


def ensure_ric(env):
    if env == "vm":
        run_cmd(["./ric/ricctl.sh", "up"])
        run_cmd(["./ric/ricctl.sh", "up-e2term"])
        return wait_http("http://127.0.0.13:8080/ric/v1/get_all_e2nodes")
    run_cmd(["docker", "compose", "-f", "ric/docker-compose.yml", "up", "-d", "dbaas"])
    for _ in range(30):
        r = subprocess.run(["docker", "compose", "-f", "ric/docker-compose.yml",
                            "exec", "-T", "dbaas", "redis-cli", "ping"],
                           cwd=ROOT, capture_output=True, text=True)
        if "PONG" in r.stdout:
            break
        time.sleep(1)
    run_cmd(["docker", "compose", "-f", "ric/docker-compose.yml", "up", "-d",
             "rtmgr_sim", "submgr", "e2mgr", "e2term", "python_xapp_runner"])
    return wait_http("http://127.0.0.1:8080/ric/v1/get_all_e2nodes")


def stop_xapp(env):
    if env == "vm":
        pod = ["podman", "--storage-driver", "vfs", "--root",
               os.path.join(ROOT, "containers-storage-vfs"),
               "--runroot", "/run/containers/storage-vfs"]
        subprocess.run(pod + ["stop", "-t", "5", "kpimon_xapp_webui"],
                       capture_output=True)
    else:
        subprocess.run(["docker", "compose", "-f", "ric/docker-compose.yml",
                        "exec", "-T", "python_xapp_runner", "pkill", "-f",
                        "[k]pimon_xapp.py"], cwd=ROOT, capture_output=True)
    proc = SIM_PROCS.get("xapp")
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()


def sim_thread(preset, params):
    env = detect_env()
    with SIM_LOCK:
        SIM.update(env=env, preset=preset, params=params,
                   started_at=time.time(), summary=None)
    try:
        set_sim("starting", f"Starting {PRESETS[preset]['label']} ({env}) — ensuring RIC is up")
        if not ensure_ric(env):
            raise RuntimeError("RIC/submgr did not become ready")
        cooldown = 16 if env == "vm" else 12
        wait_s = cooldown - (time.time() - LAST_DISCONNECT[0])
        if LAST_DISCONNECT[0] == 0:
            wait_s = cooldown  # e2term just restarted / unknown prior disconnect
        if wait_s > 0:
            set_sim("starting", f"Waiting {wait_s:.0f}s (e2mgr re-setup cooldown)")
            time.sleep(wait_s)
        with LOCK:
            STATE["latest"] = {}; STATE["history"] = {}
            STATE["indications"] = 0; STATE["control_queue"].clear()
        broadcast({"type": "reset"})
        os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)
        os.makedirs(os.path.join(ROOT, "results"), exist_ok=True)
        scen_log = os.path.join(ROOT, "logs", "webui-scenario.log")
        xapp_log = os.path.join(ROOT, "logs", "webui-xapp.log")
        bin_path = os.path.join(ROOT, "ns3-mmwave/build/scratch/"
                                      "ns3.42-kpi-monitor-scenario-optimized")
        if not os.path.exists(bin_path):
            raise RuntimeError("scenario binary not built; run setup first")
        scen_env = dict(os.environ)
        scen_env["no_proxy"] = "127.0.0.1,127.0.0.10,127.0.0.11,127.0.0.13,127.0.0.15,127.0.0.20,localhost"
        scen_env["NO_PROXY"] = scen_env["no_proxy"]
        args = [bin_path,
                f"--numGnbs={params['numGnbs']}", f"--numUes={params['numUes']}",
                f"--movingUes={'true' if params['movingUes'] else 'false'}",
                f"--ueDistance={params['ueDistance']}",
                f"--simTime={params['simTime']}",
                f"--reportPeriod={params['reportPeriod']}",
                f"--csvFile={os.path.join(ROOT, 'results', 'webui-scenario.csv')}"]
        if env == "vm":
            scen_env["LD_PRELOAD"] = os.path.join(
                ROOT, "sctp-shim/libsctp_usrsctp_shim.so")
            args += ["--ricIp=127.0.0.1", "--localIp=127.0.0.1"]
        else:
            args += ["--ricIp=10.0.2.10", "--ricPort=36421", "--localIp=0.0.0.0"]
        set_sim("starting", "Starting ns3-mmWave scenario, waiting for E2 Setup")
        with open(scen_log, "w") as lf:
            scen = subprocess.Popen(args, cwd=ROOT, stdout=lf,
                                    stderr=subprocess.STDOUT, env=scen_env)
        SIM_PROCS["scenario"] = scen
        stop_flag = [False]
        threading.Thread(target=tail_log, args=(scen_log, "sim", stop_flag),
                         daemon=True).start()
        end = time.time() + 180
        setup_ok = False
        while time.time() < end:
            if scen.poll() is not None:
                break
            try:
                if "E2SetupResponse received" in open(scen_log).read():
                    setup_ok = True
                    break
            except Exception:
                pass
            time.sleep(1)
        if not setup_ok:
            raise RuntimeError("E2 Setup did not complete; see logs/webui-scenario.log")
        add_event("E2 Setup complete — starting KPI monitor xApp", "sim")
        ue_ids = ",".join(str(i) for i in range(1, params["numUes"] + 1))
        webui_host = CFG["webui_host_for_xapp"] or (
            "127.0.0.1" if env == "vm" else "10.0.2.1")
        webui_url = f"http://{webui_host}:{CFG['port']}"
        shutil.rmtree(os.path.join(ROOT, "ric/xApps/python/results"),
                      ignore_errors=True)
        if env == "ubuntu":
            # a previous xApp may still hold its HTTP callback port
            # restart runner: a previous xApp leaves a stale RMR peer
            # connection in e2term and indications stop flowing
            run_cmd(["docker", "compose", "-f", "ric/docker-compose.yml",
                     "restart", "python_xapp_runner"])
            time.sleep(3)
        http_port = str(18090 + int(time.time()) % 500)
        if env == "vm":
            pod = ["podman", "--storage-driver", "vfs", "--root",
                   os.path.join(ROOT, "containers-storage-vfs"),
                   "--runroot", "/run/containers/storage-vfs"]
            subprocess.run(pod + ["rm", "-f", "kpimon_xapp_webui"],
                           capture_output=True)
            xargs = pod + ["run", "--rm", "--network", "host",
                           "--name", "kpimon_xapp_webui",
                           "-e", "PYTHONUNBUFFERED=1",
                           "-e", "PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION=python",
                           "-e", "RMR_SEED_RT=/opt/ric/config/uta-rtg.rt",
                           "-e", "RMR_SRC_ID=127.0.0.20", "-e", "RMR_CTL_PORT=14564",
                           "-e", "RMR_RTG_SVC=",
                           "-e", f"no_proxy={scen_env['no_proxy']}",
                           "-e", f"NO_PROXY={scen_env['no_proxy']}",
                           "-e", "XAPP_IP=127.0.0.20",
                           "-e", "SUB_MGR_URI=http://127.0.0.13:8088/ric/v1",
                           "-v", os.path.join(ROOT, "ric/ric/configs-hostnet/routes.rtg") + ":/opt/ric/config/uta-rtg.rt",
                           "-v", os.path.join(ROOT, "ric/xApps/python") + ":/opt/xApps",
                           "localhost/python_xapp_runner:m-release",
                           "python3", "/opt/xApps/kpimon_xapp.py",
                           "--rmr_port", "4562", "--http_server_port", http_port,
                           "--ue_ids", ue_ids,
                           "--webui_url", webui_url,
                           "--submgr_debug_url", "http://127.0.0.13:8080",
                           "--out_dir", "/opt/xApps/results"]
        else:
            xargs = ["docker", "compose", "-f", "ric/docker-compose.yml",
                     "exec", "-T", "python_xapp_runner",
                     "python3", "/opt/xApps/kpimon_xapp.py",
                     "--rmr_port", "4560", "--http_server_port", http_port,
                     "--ue_ids", ue_ids,
                     "--webui_url", webui_url,
                     "--submgr_debug_url", "http://10.0.2.13:8080",
                     "--out_dir", "/opt/xApps/results"]
        with open(xapp_log, "w") as lf:
            xapp = subprocess.Popen(xargs, cwd=ROOT, stdout=lf,
                                    stderr=subprocess.STDOUT, env=scen_env)
        SIM_PROCS["xapp"] = xapp
        threading.Thread(target=tail_log, args=(xapp_log, "xapp", stop_flag),
                         daemon=True).start()
        set_sim("running", f"Running {PRESETS[preset]['label']}: "
                           f"{params['numGnbs']} gNB, {params['numUes']} UE, "
                           f"simTime {params['simTime']}s")
        rc = scen.wait()
        LAST_DISCONNECT[0] = time.time()
        time.sleep(3)
        stop_xapp(env)
        stop_flag[0] = True
        src = os.path.join(ROOT, "ric/xApps/python/results/kpi-monitor.csv")
        if os.path.exists(src):
            shutil.copy(src, os.path.join(ROOT, "results/webui-kpi-monitor.csv"))
        with LOCK:
            summary = {"indications": STATE["indications"],
                       "ues": len(STATE["latest"]), "scenario_exit": rc}
        with SIM_LOCK:
            SIM["summary"] = summary
        if SIM["state"] == "stopping":
            set_sim("idle", f"Stopped. {summary['indications']} indications, "
                            f"{summary['ues']} UEs.")
        else:
            set_sim("done", f"Finished (exit {rc}). {summary['indications']} "
                            f"indications, {summary['ues']} UEs. "
                            f"CSV: results/webui-kpi-monitor.csv")
    except Exception as e:
        LAST_DISCONNECT[0] = time.time()
        for name in ("scenario",):
            proc = SIM_PROCS.get(name)
            if proc and proc.poll() is None:
                proc.terminate()
        try:
            stop_xapp(env)
        except Exception:
            pass
        set_sim("error", f"Simulation error: {e}")


def sim_start(preset, params):
    with SIM_LOCK:
        if SIM["state"] in ("starting", "running", "stopping"):
            return None
        SIM["state"] = "starting"
    threading.Thread(target=sim_thread, args=(preset, params),
                     daemon=True).start()
    return sim_snapshot()


def sim_stop(stop_ric=False):
    env = detect_env()
    with SIM_LOCK:
        if SIM["state"] not in ("starting", "running"):
            return None
        SIM["state"] = "stopping"
    broadcast({"type": "sim", "sim": sim_snapshot()})
    add_event("Stopping simulation", "sim")
    proc = SIM_PROCS.get("scenario")
    if proc and proc.poll() is None:
        proc.terminate()
    # sim_thread observes scenario exit, stops xApp, sets idle.
    if stop_ric:
        def _down():
            time.sleep(6)
            if env == "vm":
                run_cmd(["./ric/ricctl.sh", "down"])
            else:
                run_cmd(["docker", "compose", "-f", "ric/docker-compose.yml", "down"])
            add_event("RIC stopped", "sim")
        threading.Thread(target=_down, daemon=True).start()
    return sim_snapshot()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = open(os.path.join(HERE, "index.html"), "rb").read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api/sim/status":
            self._json(sim_snapshot())
        elif self.path == "/api/state":
            self._json(snapshot())
        elif self.path == "/api/control/next":
            with LOCK:
                cmd = STATE["control_queue"].popleft() \
                    if STATE["control_queue"] else None
            self._json({"command": cmd})
        elif self.path == "/api/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            q = deque()
            SUBSCRIBERS.add(q)
            try:
                self.wfile.write(b"data: " +
                                 json.dumps({"type": "hello"}).encode() +
                                 b"\n\n")
                self.wfile.flush()
                last_ping = time.time()
                while True:
                    while q:
                        self.wfile.write(q.popleft())
                        self.wfile.flush()
                    if time.time() - last_ping > 10:
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
                        last_ping = time.time()
                    time.sleep(0.2)
            except Exception:
                pass
            finally:
                SUBSCRIBERS.discard(q)
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return self._json({"error": "bad json"}, 400)
        if self.path == "/api/ingest":
            if payload.get("type") == "event":
                add_event(payload.get("text", ""), payload.get("kind", "xapp"))
            else:
                with LOCK:
                    STATE["indications"] += 1
                for rec in payload.get("records", []):
                    ingest_record(rec)
            self._json({"ok": True})
        elif self.path == "/api/sim/start":
            preset = payload.get("preset", "custom")
            if preset not in PRESETS:
                return self._json({"error": "unknown preset"}, 400)
            raw = dict(PRESETS[preset]["params"])
            raw.update(payload.get("params") or {})
            try:
                params = validate_params(raw)
            except Exception as e:
                return self._json({"error": str(e)}, 400)
            snap = sim_start(preset, params)
            if snap is None:
                return self._json({"error": "simulation already running",
                                   "sim": sim_snapshot()}, 409)
            self._json({"ok": True, "sim": snap})
        elif self.path == "/api/sim/stop":
            snap = sim_stop(bool(payload.get("stop_ric")))
            if snap is None:
                return self._json({"error": "no simulation running",
                                   "sim": sim_snapshot()}, 409)
            self._json({"ok": True, "sim": snap})
        elif self.path == "/api/control":
            try:
                dedicated = max(0, min(100, int(payload["dedicated_prb"])))
            except Exception:
                return self._json({"error": "dedicated_prb 0..100"}, 400)
            cmd = {"dedicated_prb": dedicated, "t": time.time()}
            with LOCK:
                STATE["control_queue"].append(cmd)
                STATE["control_last"] = cmd
            add_event(f"RC control queued: dedicated PRB {dedicated}%", "control")
            self._json({"ok": True, "command": cmd})
        else:
            self._json({"error": "not found"}, 404)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8089)
    ap.add_argument("--submgr-debug-url", default="http://127.0.0.1:8080")
    ap.add_argument("--env", default="auto", choices=["auto", "vm", "ubuntu"],
                    help="vm = hostnet+shim via ricctl; ubuntu = docker bridge")
    ap.add_argument("--webui-host-for-xapp", default="",
                    help="host IP the xApp uses to reach this WebUI")
    ap.add_argument("--jsonl", default="",
                    help="fallback: tail xApp JSONL file")
    args = ap.parse_args()
    CFG.update(env=args.env, port=args.port,
               webui_host_for_xapp=args.webui_host_for_xapp)
    threading.Thread(target=poll_ric, args=(args.submgr_debug_url,),
                     daemon=True).start()
    if args.jsonl:
        threading.Thread(target=tail_jsonl, args=(args.jsonl,),
                         daemon=True).start()
    add_event("WebUI backend started", "ric")
    print(f"[webui] http://{args.host}:{args.port}/  "
          f"(submgr {args.submgr_debug_url})", flush=True)
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()
