"""Exercises the llama-server adapter against a stand-in binary (no model needed)."""

import hashlib
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from eacg.runtime import Cancelled, DockerEngine, NativeEngine, RuntimeFailure, sandboxed

FAKE = '''
import json, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
args = sys.argv[1:]
if "--version" in args:
    print("version: %d (fake)", file=sys.stderr); sys.exit()
opt = lambda n: args[args.index(n) + 1]
key = open(opt("--api-key-file")).read() if "--api-key-file" in args else None
class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def reply(self, code, body):
        data = json.dumps(body).encode(); self.send_response(code); self.send_header('Content-Length', str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self): self.reply(200, {})
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if key and self.headers["Authorization"] != "Bearer " + key: return self.reply(401, {})
        if self.path == "/apply-template":
            return self.reply(200, {"prompt": "<user>" + body["messages"][0]["content"] + "<bot>"})
        n = 0
        self.send_response(200); self.send_header("Transfer-Encoding", "chunked"); self.end_headers()
        def event(e):
            data = ("data: " + json.dumps(e) + "\\n\\n").encode()
            self.wfile.write(b"%%x\\r\\n" %% len(data) + data + b"\\r\\n"); self.wfile.flush()
        if "slow" in body["prompt"]:
            event({"content": "part", "tokens": [1], "stop": False}); time.sleep(5)
        event({"content": "[" + body["prompt"] + "]", "tokens": [1, 2], "stop": False})
        event({"content": "", "stop": True, "stop_type": "eos", "tokens_evaluated": 7,
               "timings": {"predicted_per_second": 42.0}})
        self.wfile.write(b"0\\r\\n\\r\\n")
ThreadingHTTPServer((opt("--host"), int(opt("--port"))), H).serve_forever()
'''


@unittest.skipUnless(os.name == "posix", "stand-in binary needs a shebang")
class LlamaRuntimeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        model = self.dir / "m.gguf"
        model.write_bytes(b"weights")
        self.spec = {"path": str(model), "sha256": hashlib.sha256(b"weights").hexdigest(),
                     "min_ram_mb": 10}

    def tearDown(self):
        self.tmp.cleanup()

    def binary(self, build):
        path = self.dir / f"llama-{build}"
        script = path.with_suffix(".py")
        script.write_text(FAKE % build)
        # via sh, because a shebang cannot hold an interpreter path with spaces
        path.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n')
        path.chmod(0o700)
        return str(path)

    def test_old_build_is_refused(self):
        with self.assertRaises(SystemExit):
            NativeEngine(self.binary(8000))

    def test_native_engine(self):
        self.check(NativeEngine(self.binary(9000)))

    def test_docker_engine(self):
        """A stand-in `docker` records the flags and runs the stand-in server directly."""
        fake = self.dir / "docker"
        self.binary(9000)
        fake.write_text(f"""#!/bin/sh
echo "$@" >>"{self.dir}/calls"
case "$1" in
 run) shift; while [ "$1" != the-image ]; do shift; done; shift
   "{self.dir}/llama-9000" "$@" >/dev/null 2>&1 & echo $! >"{self.dir}/pid";;
 inspect) kill -0 $(cat "{self.dir}/pid") 2>/dev/null && echo true;;
 exec) shift; [ "$1" = -i ] && shift; shift; exec "$@";;
 rm) kill -9 $(cat "{self.dir}/pid");;
esac
""")
        fake.chmod(0o700)
        with mock.patch.dict(os.environ, {"PATH": f"{self.dir}:{os.environ['PATH']}"}):
            engine = DockerEngine("the-image")
            self.check(engine)
            engine.close()
        run = next(x for x in (self.dir / "calls").read_text().splitlines() if x.startswith("run"))
        for flag in ("--network none", "--read-only", "--cap-drop ALL", "--pull never", "--memory 10m",
                     "no-new-privileges", ",readonly", "--cpus"):
            self.assertIn(flag, run)
        self.assertNotIn("-p ", run)

    def check(self, runtime):
        self.addCleanup(runtime.close)
        seen = []

        def ask(text, partial="", n=0, cancel=None):
            task = {"messages": [{"role": "user", "content": text}], "partial": partial,
                    "partial_tokens": n, "max_tokens": 50, "temperature": 0}
            return runtime.generate(task, self.spec, cancel or threading.Event(),
                                    lambda *a: seen.append(a))

        out = ask("hi")
        self.assertEqual((out.text, out.completion_tokens, out.finish_reason, out.tok_per_sec),
                         ("[<user>hi<bot>]", 2, "stop", 42.0))
        # resuming: the model sees the earlier text, and it is kept in the answer
        out = ask("hi", "abc", 3)
        self.assertEqual((out.text, out.completion_tokens), ("abc[<user>hi<bot>abc]", 5))
        cancel = threading.Event()
        threading.Timer(0.4, cancel.set).start()
        started = time.time()
        with self.assertRaises(Cancelled):
            ask("slow", cancel=cancel)
        self.assertLess(time.time() - started, 2)
        self.assertEqual(seen[-1], ("part", 1))

    def test_wrong_checksum_is_refused(self):
        runtime = NativeEngine(self.binary(9000))
        with self.assertRaises(RuntimeFailure):
            runtime._start({**self.spec, "sha256": "0" * 64}, threading.Event())

    @unittest.skipUnless(sys.platform == "darwin", "macOS sandbox")
    def test_sandbox_blocks_network_and_home_writes(self):
        def run(code):
            return subprocess.run(sandboxed([sys.executable, "-c", code]),
                                  capture_output=True, text=True).stderr
        self.assertIn("PermissionError", run(
            "import socket; socket.create_connection(('192.0.2.1', 443), 2)"))
        self.assertIn("PermissionError", run(
            "from pathlib import Path; (Path.home() / 'eacg-sandbox-test').touch()"))


if __name__ == "__main__":
    unittest.main()
