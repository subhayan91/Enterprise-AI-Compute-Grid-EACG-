"""Inference engines: a mock for trials, and llama-server in Docker or as a native process.

generate() can continue from text another laptop already produced, and reports
progress so the agent can checkpoint it.
"""

import hashlib
import http.client
import json
import os
import platform
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

# Mirror these in your own registry and set "engine_image" in agent.json to use it.
IMAGE_CPU = ("ghcr.io/ggml-org/llama.cpp:server-b13741"
             "@sha256:f4f011fbe563d864a1cac994d9f12962c58ce6b2cc62eaf75da758a85e2fb6b2")
IMAGE_CUDA = ("ghcr.io/ggml-org/llama.cpp:server-cuda-b13741"
              "@sha256:10d74142ccd8580406e68b1da47d449abec619627e80fb1cce10fc75734fdc3a")
MIN_LLAMA_BUILD = 8146  # first build with the fix for CVE-2026-27940


class Cancelled(Exception):
    pass


class RuntimeFailure(Exception):
    """Carries only fixed messages, never prompt text."""


@dataclass
class Output:
    text: str               # everything, including the part we resumed from
    prompt_tokens: int
    completion_tokens: int
    finish_reason: str
    tok_per_sec: float


class MockRuntime:
    """Writes "w1 w2 w3 ..." so resuming on another laptop is easy to see."""

    def __init__(self, words=5, delay=0.0):
        self.words, self.delay = words, delay
        self.reserved_mb, self.cpu_percent = 0, 100

    def generate(self, task, spec, cancel, progress) -> Output:
        text, n, start = task["partial"], task["partial_tokens"], time.time()
        first = n
        total = min(self.words, task["max_tokens"])
        while n < total:
            if cancel.wait(self.delay):
                raise Cancelled
            n += 1
            text += ("" if n == 1 else " ") + f"w{n}"
            progress(text, n)
        rate = (n - first) / max(time.time() - start, 1e-3)
        prompt = sum(len(m["content"].split()) for m in task["messages"])
        return Output(text, prompt, n, "length" if n < self.words else "stop", rate)

    def close(self):
        pass


def file_sha256(path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        while chunk := f.read(2**20):
            h.update(chunk)
    return h.hexdigest()


def verify_model(path, expected_sha256: str) -> None:
    if file_sha256(path) != expected_sha256.lower():
        raise RuntimeFailure("model checksum mismatch; refusing to load it")


def find_llama():
    return os.environ.get("EACG_LLAMA_SERVER") or shutil.which("llama-server")


def sandboxed(cmd):
    """macOS: no network except loopback, no writes to the home folder."""
    if platform.system() != "Darwin" or not Path("/usr/bin/sandbox-exec").exists():
        return cmd
    home = str(Path.home()).replace("\\", "\\\\").replace('"', '\\"')
    profile = ('(version 1)(allow default)(deny network*)'
               '(allow network-bind network-inbound (local ip "localhost:*"))'
               '(allow network-outbound (remote ip "localhost:*"))'
               f'(deny file-write* (subpath "{home}"))')
    return ["/usr/bin/sandbox-exec", "-p", profile, *cmd]


def server_args(spec, port, cpu_percent):
    threads = max(1, int((os.cpu_count() or 1) * cpu_percent / 100))
    return ["--host", "127.0.0.1", "--port", str(port), "--no-webui", "--no-slots", "--offline",
            "--sleep-idle-seconds", "300",  # frees memory even if the agent dies
            "-t", str(threads), "-c", str(spec.get("context", 4096)), "-np", "1"]


class LlamaEngine:
    """Shared logic. Subclasses decide where llama-server runs and how to reach it."""

    def __init__(self):
        self.loaded, self.reserved_mb, self.cpu_percent = None, 0, 50

    def _start(self, spec, cancel):
        self.close()
        verify_model(spec["path"], spec["sha256"])
        self.reserved_mb = spec.get("min_ram_mb", 0)
        self._launch(spec)
        for _ in range(1200):
            if cancel.wait(0.25):
                raise Cancelled
            if self._healthy():
                self.loaded = (spec["sha256"], self.cpu_percent)
                return
            if not self._alive():
                raise RuntimeFailure("llama-server exited during start-up")
        raise RuntimeFailure("llama-server did not become healthy")

    def generate(self, task, spec, cancel, progress) -> Output:
        if self.loaded != (spec["sha256"], self.cpu_percent) or not self._alive():
            self._start(spec, cancel)
        done = threading.Event()

        def abort():  # works even before the first token arrives
            while not done.wait(0.1):
                if cancel.is_set():
                    self._abort()

        threading.Thread(target=abort, daemon=True).start()
        text, n = task["partial"], task["partial_tokens"]
        try:
            reply = b"".join(self._send("/apply-template", {"messages": task["messages"]}))
            prompt = json.loads(reply)["prompt"]
            for line in self._send("/completion", {
                    "prompt": prompt + text, "n_predict": task["max_tokens"] - n,
                    "temperature": task["temperature"], "stream": True}):
                if not line.startswith(b"data: "):
                    continue
                event = json.loads(line[6:])
                if event.get("content"):
                    text += event["content"]
                    n += len(event.get("tokens") or [0])
                    progress(text, n)
                if event.get("stop"):
                    return Output(text, event.get("tokens_evaluated", 0), n,
                                  "length" if event.get("stop_type") == "limit" else "stop",
                                  event.get("timings", {}).get("predicted_per_second") or 0)
            raise RuntimeFailure("llama-server stopped mid-answer")
        except (OSError, ValueError, KeyError, http.client.HTTPException, RuntimeFailure) as e:
            if cancel.is_set():
                raise Cancelled from None
            raise e if isinstance(e, RuntimeFailure) else RuntimeFailure("llama-server failed") from None
        finally:
            done.set()


class NativeEngine(LlamaEngine):
    """A child process on loopback with a random key. Needed for the GPU on Macs."""

    def __init__(self, binary: str):
        super().__init__()
        out = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=30)
        m = re.search(r"version:\s*b?(\d+)", out.stdout + out.stderr)
        if not m or int(m.group(1)) < MIN_LLAMA_BUILD:
            raise SystemExit(f"llama-server build {MIN_LLAMA_BUILD} or newer is required")
        self.binary, self.proc, self.keyfile, self.sock = binary, None, None, None

    def _launch(self, spec):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.key = secrets.token_urlsafe(32)
        fd, self.keyfile = tempfile.mkstemp()  # 0600; keeps the key out of `ps`
        os.write(fd, self.key.encode())
        os.close(fd)
        cmd = sandboxed([self.binary, "-m", str(spec["path"]), "--api-key-file", self.keyfile,
                         *server_args(spec, self.port, self.cpu_percent)])
        if os.name == "posix":
            cmd = ["nice", "-n", "19", *cmd]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     creationflags=getattr(subprocess, "IDLE_PRIORITY_CLASS", 0))

    def _alive(self):
        return self.proc is not None and self.proc.poll() is None

    def _healthy(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
        try:
            c.request("GET", "/health")
            return c.getresponse().status == 200
        except OSError:
            return False
        finally:
            c.close()

    def _send(self, path, body):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=600)
        try:
            conn.connect()
            self.sock = conn.sock
            conn.request("POST", path, json.dumps(body),
                         {"Authorization": f"Bearer {self.key}", "Content-Type": "application/json"})
            resp = conn.getresponse()
            if resp.status != 200:
                raise RuntimeFailure(f"llama-server returned {resp.status}")
            yield from resp
        finally:
            conn.close()

    def _abort(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except (OSError, AttributeError):
            pass

    def close(self):
        if self.proc:
            self.proc.kill()  # releases RAM and VRAM immediately
            self.proc.wait()
        if self.keyfile:
            Path(self.keyfile).unlink(missing_ok=True)
        self.proc = self.loaded = self.keyfile = None
        self.reserved_mb = 0


class DockerEngine(LlamaEngine):
    """llama-server in a container that has no network at all.

    The agent reaches it with `docker exec ... curl` over stdin and stdout, so there
    is no port to publish and nothing the model process could send data to.
    """

    def __init__(self, image: str, gpu=False, owner="default"):
        super().__init__()
        self.image, self.gpu, self.name = image, gpu, None
        self.label = "eacg.engine=" + hashlib.sha256(owner.encode()).hexdigest()[:12]
        if self._docker("image", "inspect", image).returncode:
            raise SystemExit(f"engine image missing; run: docker pull {image}")
        # containers left over from an agent that was killed
        old = self._docker("ps", "-aq", "--filter", f"label={self.label}").stdout.split()
        if old:
            self._docker("rm", "-f", *old)

    @staticmethod
    def _docker(*args):
        try:
            return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            raise OSError("Docker is not responding") from None

    def _launch(self, spec):
        self.name = "eacg-engine-" + secrets.token_hex(4)
        cpus = max(1, (os.cpu_count() or 1) * self.cpu_percent / 100)
        user = f"{os.getuid()}:{os.getgid()}" if hasattr(os, "getuid") else "65534:65534"
        out = self._docker(
            "run", "-d", "--rm", "--name", self.name, "--label", self.label, "--pull", "never",
            "--network", "none", "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--pids-limit", "256", "--user", user,
            "--log-driver", "none", "--cpus", f"{cpus:g}", "--memory", f"{spec['min_ram_mb']}m",
            "--mount", f"type=bind,source={spec['path']},target=/model.gguf,readonly",
            *(["--gpus", "all"] if self.gpu else []),
            self.image, "-m", "/model.gguf", *server_args(spec, 8080, self.cpu_percent))
        if out.returncode:
            self.name = None
            raise RuntimeFailure("Docker could not start the engine")

    def _alive(self):
        return self.name is not None and self._docker(
            "inspect", "-f", "{{.State.Running}}", self.name).stdout.strip() == "true"

    def _healthy(self):
        return self._docker("exec", self.name, "curl", "-sf", "http://127.0.0.1:8080/health").returncode == 0

    def _send(self, path, body):
        name = self.name
        if not name:
            raise RuntimeFailure("engine was stopped")
        proc = subprocess.Popen(
            ["docker", "exec", "-i", name, "curl", "-sSN", "--fail", "-H",
             "Content-Type: application/json", "--data-binary", "@-", f"http://127.0.0.1:8080{path}"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            proc.stdin.write(json.dumps(body).encode())
            proc.stdin.close()
            yield from proc.stdout
            if proc.wait(10):
                raise RuntimeFailure("llama-server request failed")
        finally:
            proc.kill()
            proc.wait()
            proc.stdout.close()

    def _abort(self):
        self.close()

    def close(self):
        name, self.name = self.name, None
        if name:
            self._docker("rm", "-f", name)
        self.loaded, self.reserved_mb = None, 0


def docker_ready() -> bool:
    try:
        return DockerEngine._docker("info").returncode == 0
    except OSError:
        return False
