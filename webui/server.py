#!/usr/bin/env python3
"""Liquid-glass WebUI backend for the m-release RIC + ns3-mmWave KPI monitor.

Python stdlib only. Data path:
  KPI monitor xApp --POST /api/ingest--> this server --SSE /api/stream--> browser
Fallback: --jsonl PATH tails the xApp JSONL output file.
RC control: browser POST /api/control {dedicated_prb} queues a command;
the xApp polls GET /api/control/next and sends E2SM-RC Style 2 Action 6.
Status: polls submgr debug REST for connected E2 nodes.
"""
import argparse, json, os, threading, time, urllib.request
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
    ap.add_argument("--jsonl", default="",
                    help="fallback: tail xApp JSONL file")
    args = ap.parse_args()
    threading.Thread(target=poll_ric, args=(args.submgr_debug_url,),
                     daemon=True).start()
    if args.jsonl:
        threading.Thread(target=tail_jsonl, args=(args.jsonl,),
                         daemon=True).start()
    add_event("WebUI backend started", "ric")
    print(f"[webui] http://{args.host}:{args.port}/  "
          f"(submgr {args.submgr_debug_url})", flush=True)
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()
