#!/usr/bin/env python3
"""Server overhead with many simulated laptops (no inference), over real TLS on loopback."""

import argparse
import json
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from eacg import security
from eacg.net import ApiError, Client


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--laptops", type=int, default=300)
    p.add_argument("--items", type=int, default=3000)
    p.add_argument("--port", type=int, default=8766)
    a = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp) / "s"
        run = [sys.executable, "-m", "eacg"]
        srv = subprocess.Popen([*run, "serve", "--dir", str(d), "--vpn", "127.0.0.0/8", "--host",
                                "127.0.0.1", "--port", str(a.port)], stdout=subprocess.PIPE)
        srv.stdout.readline()
        try:
            (Path(tmp) / "m").write_bytes(b"x")
            subprocess.run([*run, "model", "add", str(Path(tmp) / "m"), "--name", "m", "--dir", str(d)],
                           check=True, stdout=subprocess.DEVNULL)
            c = json.loads((d / "admin.json").read_text())
            make = lambda token="": Client(c["url"], token, c["pin"], c["networks"])
            admin = make(c["token"])
            code = security.unpack("join", admin.call("POST", "/admin/invites", {"uses": a.laptops})["token"])["code"]
            app = make(admin.call("POST", "/admin/keys", {"name": "load", "quota": 10**9})["key"])
            stop, errors, ready = threading.Event(), [], threading.Semaphore(0)

            def laptop():
                try:
                    me = make()
                    me.token = me.call("POST", "/agent/enroll", {"code": code, "name": "sim"})["token"]
                    ready.release()
                    while not stop.is_set():
                        t = me.call("POST", "/agent/poll", {"eligible": True, "models": ["m"], "wait": 5})["task"]
                        if t:
                            me.call("POST", "/agent/result", {"task_id": t["id"], "fence": t["fence"],
                                    "status": "completed", "content": "ok", "completion_tokens": 1})
                except (OSError, ApiError) as e:
                    errors.append(repr(e))
                    ready.release()

            for _ in range(a.laptops):
                threading.Thread(target=laptop, daemon=True).start()
            for _ in range(a.laptops):
                ready.acquire()
            time.sleep(1)
            times = []
            for _ in range(50):
                t = time.time()
                app.call("POST", "/v1/chat/completions",
                         {"model": "m", "messages": [{"role": "user", "content": "x"}]})
                times.append((time.time() - t) * 1000)
            q = statistics.quantiles(times, n=20)
            print(f"{a.laptops} laptops waiting; request overhead p50 {statistics.median(times):.0f} ms, p95 {q[18]:.0f} ms")
            t = time.time()
            done = 0
            for start in range(0, a.items, 1000):
                n = min(1000, a.items - start)
                job = app.call("POST", "/v1/jobs", {"model": "m", "items":
                               [{"messages": [{"role": "user", "content": "x" * 2000}]}] * n})["id"]
                while app.call("GET", f"/v1/jobs/{job}")["status"] != "finished":
                    time.sleep(0.2)
                done += n
            print(f"{done} job items dispatched and returned in {time.time() - t:.1f} s "
                  f"({done / (time.time() - t):.0f}/s); errors: {len(errors)} {errors[:2]}")
            stop.set()
        finally:
            srv.terminate()
            srv.wait()


if __name__ == "__main__":
    main()
