"""Laptop agent. Connects out over the VPN, pulls work, and yields to the employee."""

import json
import platform
import shutil
import signal
import subprocess
import threading
import time
from dataclasses import replace
from pathlib import Path

from . import __version__, security, sensors
from .net import ApiError, Client
from .policy import Policy
from .runtime import Cancelled, RuntimeFailure, file_sha256


def join(token: str, home, dedicated=False, engine="mock", image=None) -> dict:
    """Exchange an invite for a device identity and write the local config."""
    invite = security.unpack("join", token)
    if (invite["pool"] == "reserve") != dedicated:
        raise ValueError("private-cloud invites need --dedicated, laptop invites must not use it")
    client = Client(invite["url"], "", invite["pin"], invite["networks"])
    if not client.on_vpn():
        raise ValueError("connect to the company VPN first")
    device = client.call("POST", "/agent/enroll", {"code": invite["code"], "name": platform.node()})
    client.close()
    config = {"url": invite["url"], "pin": invite["pin"], "networks": invite["networks"],
              "publisher": invite["publisher"], "token": device["token"],
              "device_id": device["device_id"], "max_models": 2, "download_mb_per_sec": 20,
              "engine": engine, "engine_image": image,
              "policy": {"dedicated": True, "cpu_percent": 100} if dedicated else {}}
    home = Path(home)
    home.mkdir(parents=True, exist_ok=True)
    security.write_private(home / "agent.json", json.dumps(config, indent=2))
    return config


class Agent:
    def __init__(self, config, home, runtime, read=sensors.read, interval=1.0, contact=3.0):
        self.cfg, self.home, self.runtime, self.read = config, Path(home), runtime, read
        policy = {"pause_file": str(self.home / "PAUSE"), **config.get("policy", {})}
        self.floor = self.policy = Policy(**policy)  # the Command Center can only tighten this
        self.client = Client(config["url"], config["token"], config["pin"], config["networks"])
        self.interval, self.contact = interval, contact
        self.hardware = sensors.hardware()
        self.models_dir = self.home / "models"
        self.models_dir.mkdir(parents=True, exist_ok=True)
        self.catalog = {"version": -1, "models": {}}
        self.ready = {}       # model name -> spec with a local path, checksum verified
        self.tok_per_sec, self.rtt_ms, self.last_work = 0.0, None, 0.0
        self.free_mb = 0
        self.pending = False  # a model download is unfinished
        self.stop, self.busy = threading.Event(), False

    # ---- may we run? ----
    def blocked(self, running=False) -> list:
        if self.stop.is_set():
            return ["agent shutting down"]
        if not self.client.on_vpn():
            return ["not connected to the company VPN"]
        snap = self.read()
        if snap.free_ram_mb is not None:  # our own loaded model does not count against us
            snap = replace(snap, free_ram_mb=snap.free_ram_mb + self.runtime.reserved_mb)
            self.free_mb = snap.free_ram_mb
        return self.policy.violations(snap, running, time.time() - self.last_work < 180)

    # ---- models ----
    def wanted(self) -> dict:
        """The largest approved models that fit in 60% of this computer's memory."""
        budget = (self.hardware["ram_mb"] or 0) * 0.6
        fits = sorted(((s["min_ram_mb"], n) for n, s in self.catalog["models"].items()
                       if s["min_ram_mb"] <= budget), reverse=True)
        return {n: self.catalog["models"][n] for _, n in fits[:self.cfg.get("max_models", 2)]}

    def sync_catalog(self):
        catalog = security.verify_catalog(
            self.client.call("GET", "/agent/catalog"), self.cfg["publisher"])
        state = self.home / "catalog-version"
        newest = int(state.read_text()) if state.exists() else 0
        if catalog["version"] < newest:
            raise ValueError("server offered an older model catalogue")
        state.write_text(str(catalog["version"]))
        self.catalog = catalog
        wanted = self.wanted()
        self.ready = {n: s for n, s in self.ready.items()
                      if n in wanted and wanted[n]["sha256"] == s["sha256"]}
        keep = {s["sha256"] for s in wanted.values()}
        for f in self.models_dir.iterdir():
            if f.name.split(".")[0] not in keep:
                f.unlink()  # withdrawn models leave the laptop

    def fetch_models(self, seconds=10.0) -> bool:
        """Download for a short while. Resumes where it stopped. True if work remains."""
        deadline = time.time() + seconds
        for name, spec in self.wanted().items():
            if name in self.ready:
                continue
            final = self.models_dir / spec["sha256"]
            part = final.with_suffix(".part")
            if not final.exists():
                have = part.stat().st_size if part.exists() else 0
                if shutil.disk_usage(self.models_dir).free < spec["size"] - have + 5 * 2**30:
                    continue  # always leave the employee 5 GB
                with part.open("ab") as f:
                    while have < spec["size"]:
                        if time.time() > deadline or self.blocked():
                            return True
                        started = time.time()
                        try:
                            chunk = self.client.raw("GET", f"/agent/model?name={name}&offset={have}")
                        except ApiError as e:
                            if e.status == 503:
                                self.stop.wait(2)
                                return True
                            raise
                        if not chunk:
                            break
                        f.write(chunk)
                        have += len(chunk)
                        rate = self.cfg.get("download_mb_per_sec", 20) * 2**20
                        self.stop.wait(max(0, len(chunk) / rate - (time.time() - started)))
                if file_sha256(part) != spec["sha256"]:
                    part.unlink()
                    raise ValueError("downloaded model failed its checksum")
                part.replace(final)
            self.ready[name] = {**spec, "path": str(final)}
        return False

    # ---- work ----
    def step(self, wait=0.0) -> str:
        """Report in and run at most one task. Returns what happened."""
        reasons = self.blocked()
        if reasons:
            self.runtime.close()  # give the memory back
            if not self.client.on_vpn():
                return "off-vpn"  # no contact at all
        reply = self.client.call("POST", "/agent/poll", {
            "eligible": not reasons, "reasons": reasons, 
            "models": [n for n, s in self.ready.items() if s["min_ram_mb"] <= self.free_mb],
            "hardware": self.hardware, "tok_per_sec": round(self.tok_per_sec, 1),
            "rtt_ms": self.rtt_ms, "catalog_version": self.catalog["version"],
            "version": __version__,
            "wait": 0 if self.pending else wait})
        self.policy = self.floor.tightened(reply.get("rules") or {})
        if reply["halt"]:
            self.runtime.close()
            return "halted"
        if reply["task"]:
            return self._execute(reply["task"])
        if reply["catalog_version"] != self.catalog["version"]:
            self.sync_catalog()
        if reply.get("paused"):
            self.runtime.close()
            return "paused by Command Center"
        if reasons:
            return "ineligible"
        self.pending = self.fetch_models()
        return "downloading" if self.pending else "idle"

    def _execute(self, task) -> str:
        cancel, done, why = threading.Event(), threading.Event(), []
        ident = {"task_id": task["id"], "fence": task["fence"]}
        state = {"partial": task["partial"], "partial_tokens": task["partial_tokens"]}

        def progress(text, tokens):
            nonlocal state
            state = {"partial": text, "partial_tokens": tokens}

        def stop(reason):
            why.append(reason)
            cancel.set()

        def watch_employee():
            while not cancel.is_set() and not done.wait(self.interval):
                reasons = self.blocked(running=True)
                if reasons:
                    stop(reasons[0])

        def watch_server():
            # separate thread: a hanging network must never delay yielding to the employee
            last_ok = time.time()
            while not cancel.is_set() and not done.wait(self.contact):
                started = time.time()
                try:
                    reply = self.client.call("POST", "/agent/check", {**ident, **state}, timeout=10)
                    last_ok = time.time()
                    self.rtt_ms = round((last_ok - started) * 1000, 1)
                    if reply["cancel"]:
                        stop("cancelled by server")
                except (OSError, ApiError, ValueError):
                    if time.time() - last_ok > task["lease"]:
                        stop("lost contact with server")  # it has reassigned the task by now
            self.client.close()

        # the employee may have come back during the poll
        reasons = self.blocked()
        if reasons:
            return self._report(task, "interrupted", error=reasons[0])
        if task["model"] not in self.ready:
            return self._report(task, "failed", error="model not on this device")
        self.busy = True
        watchers = [threading.Thread(target=w, daemon=True) for w in (watch_employee, watch_server)]
        for w in watchers:
            w.start()
        self.runtime.cpu_percent = self.policy.cpu_percent
        awake = self._keep_awake()
        try:
            out = self.runtime.generate(task, self.ready[task["model"]], cancel, progress)
        except Cancelled:
            self.runtime.close()
            return self._report(task, "interrupted", error=(why or ["cancelled"])[0], **state)
        except Exception as e:  # other messages could quote the prompt, so send only the type
            self.runtime.close()
            error = str(e) if isinstance(e, RuntimeFailure) else type(e).__name__
            return self._report(task, "failed", error=error, **state)
        finally:
            done.set()
            self.busy, self.last_work = False, time.time()
            if awake:
                awake.terminate()
                awake.wait()
        if out.tok_per_sec:
            old = self.tok_per_sec or out.tok_per_sec
            self.tok_per_sec = 0.7 * old + 0.3 * out.tok_per_sec
        return self._report(task, "completed", content=out.text, prompt_tokens=out.prompt_tokens,
                            completion_tokens=out.completion_tokens, finish_reason=out.finish_reason)

    @staticmethod
    def _keep_awake():
        """Stop idle sleep while a task runs. Closing the lid still sleeps the Mac."""
        if platform.system() == "Darwin":
            return subprocess.Popen(["caffeinate", "-i"])
        return None

    def _report(self, task, status, **fields) -> str:
        """Deliver the outcome, retrying through short network or server outages."""
        body = {"task_id": task["id"], "fence": task["fence"], "status": status, **fields}
        give_up = time.time() + (task["lease"] if status == "completed" else 3)
        while True:
            try:
                self.client.call("POST", "/agent/result", body, timeout=10)
                return status
            except ApiError as e:
                if e.status in (403, 409):  # the server already moved on
                    return "superseded" if status == "completed" else status
                raise
            except OSError:
                if time.time() > give_up:
                    return "undelivered"
                time.sleep(1)

    def run(self, log=print):
        def on_signal(*_):
            self.stop.set()  # a running task is checkpointed and handed back first
            if not self.busy:
                raise SystemExit(0)

        signal.signal(signal.SIGTERM, on_signal)
        signal.signal(signal.SIGINT, on_signal)
        last = None
        try:
            while not self.stop.is_set():
                try:
                    state = self.step(wait=20)
                except ApiError as e:
                    if e.status in (401, 403):
                        raise SystemExit(f"server refused this device: {e}") from None
                    state = f"server error: {e}"
                except (OSError, ValueError) as e:
                    self.runtime.close()
                    state = f"cannot reach server ({type(e).__name__})"
                if state != last or state in ("completed", "interrupted", "failed"):
                    log(f"{time.strftime('%H:%M:%S')} {state}")
                last = state
                if state not in ("idle", "completed", "interrupted", "downloading"):
                    self.stop.wait(5)
        finally:
            self.runtime.close()
