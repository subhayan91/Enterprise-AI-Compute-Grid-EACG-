import contextlib
import io
import json
import os
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from eacg import cli, coding, net, security, server
from eacg.agent import Agent, join
from eacg.audit import verify
from eacg.net import ApiError, Client
from eacg.policy import Policy
from eacg.runtime import MockRuntime, Output
from eacg.sensors import Snapshot

SECRET = "quarterly-numbers-zebra"
IDLE = Snapshot(True, 9999, 64000, True)
BUSY = Snapshot(True, 0, 64000, True)
LAN = ["127.0.0.0/8"]


class GridTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        server.init(self.dir / "srv", "127.0.0.1", 0, LAN)
        self.start()
        self.cfg_patch(url=f"https://127.0.0.1:{self.port}", port=self.port)
        self.grid.cfg.update(url=f"https://127.0.0.1:{self.port}", lease_seconds=2)
        self.admin = self.client(json.loads((self.dir / "srv/admin.json").read_text())["token"])
        self.app = self.client(self.key("app"))
        self.publish(b"weights-v1")

    def cfg_patch(self, **kw):
        path = self.dir / "srv/server.json"
        path.write_text(json.dumps({**json.loads(path.read_text()), **kw}))

    def start(self, port=None):
        self.grid = server.Grid(self.dir / "srv")
        self.srv = server.make_server(self.grid, port)
        self.port = self.srv.server_port
        self.thread = threading.Thread(target=self.srv.serve_forever, args=(0.05,), daemon=True)
        self.thread.start()

    def stop(self):
        for c in (getattr(self, "admin", None), getattr(self, "app", None)):
            if c:
                c.close()
        self.srv.shutdown()
        self.srv.server_close()
        self.grid.close()

    def tearDown(self):
        self.stop()
        self.tmp.cleanup()

    def client(self, token):
        return Client(f"https://127.0.0.1:{self.port}", token, self.grid.cfg["pin"], LAN)

    def key(self, name, **kw):
        return self.admin.call("POST", "/admin/keys", {"name": name, **kw})["key"]

    def publish(self, data, name="small", min_ram_gb=1):
        f = self.dir / "m.gguf"
        f.write_bytes(data)
        cli.main(["model", "add", str(f), "--name", name, "--min-ram-gb", str(min_ram_gb),
                  "--dir", str(self.dir / "srv")])

    def laptop(self, name="a", words=5, delay=0.0, pool="laptop"):
        token = self.admin.call("POST", "/admin/invites", {"pool": pool})["token"]
        config = join(token, self.dir / name, pool == "reserve")
        a = Agent(config, self.dir / name, MockRuntime(words, delay),
                  read=lambda: a.snap, interval=0.05, contact=0.1)
        a.snap = IDLE
        a.step()  # fetches the signed catalogue and the model
        self.assertIn("small", a.ready)
        return a

    def submit(self, n=1, client=None, level="internal", **kw):
        items = [{"messages": [{"role": "user", "content": SECRET}]}] * n
        return (client or self.app).call("POST", "/v1/jobs", {"model": "small", "items": items, **kw},
                                         headers={"X-Data-Classification": level})["id"]

    def results(self, job):
        return self.app.call("GET", f"/v1/jobs/{job}/results")["data"]

    def until(self, check, seconds=8):
        end = time.time() + seconds
        while not check():
            self.assertLess(time.time(), end, "timed out")
            time.sleep(0.02)

    def refused(self, status, fn, *args, **kw):
        with self.assertRaises(ApiError) as e:
            fn(*args, **kw)
        self.assertEqual(e.exception.status, status)

    # ---- async jobs ----
    def test_batch_is_shared_between_laptops(self):
        a, b = self.laptop("a"), self.laptop("b")
        job = self.submit(4)
        self.assertEqual([a.step(), b.step(), a.step(), b.step()], ["completed"] * 4)
        self.assertEqual([r["content"] for r in self.results(job)], ["w1 w2 w3 w4 w5"] * 4)
        self.assertEqual(self.app.call("GET", f"/v1/jobs/{job}")["status"], "finished")

    def test_interactive_request(self):
        a, out = self.laptop(), []
        t = threading.Thread(target=lambda: out.append(self.client(self.app.token).call(
            "POST", "/v1/chat/completions",
            {"model": "small", "messages": [{"role": "user", "content": "hi"}]})))
        t.start()
        self.assertEqual(a.step(wait=5), "completed")
        t.join()
        self.assertEqual(out[0]["choices"][0]["message"]["content"], "w1 w2 w3 w4 w5")

    def test_nothing_readable_on_server_disk(self):
        a = self.laptop()
        self.submit()
        a.step()
        self.submit()  # one finished, one queued
        for f in (self.dir / "srv").rglob("*"):
            if f.is_file():
                self.assertNotIn(SECRET.encode(), f.read_bytes(), f)
        self.assertTrue(verify(self.dir / "srv/audit.log"))

    def test_coding_job_from_command_line_to_patch(self):
        repo = self.dir / "repo"
        repo.mkdir()
        (repo / "a.py").write_text("x = 1\n")
        a = self.laptop()
        a.runtime.generate = lambda *_: Output("```python\nx = 2\n```", 1, 9, "stop", 1.0)
        login = security.pack("login", {"url": f"https://127.0.0.1:{self.port}", "networks": LAN,
                                        "token": self.app.token, "pin": self.grid.cfg["pin"]})
        old = os.getcwd()
        os.chdir(repo)
        out = io.StringIO()
        try:
            with mock.patch.object(cli, "HOME", self.dir / "user"), contextlib.redirect_stdout(out):
                cli.main(["login", login])
                cli.main(["code", "set x to 2", "a.py"])
                job = out.getvalue().split("job ")[1].split()[0]
                self.assertEqual(a.step(), "completed")
                cli.main(["fetch", job, "--out", "c.patch"])
            self.assertEqual(Path("a.py").read_text(), "x = 1\n")  # nothing applied by itself
            subprocess.run(["git", "apply", "c.patch"], check=True)
            self.assertEqual(Path("a.py").read_text(), "x = 2\n")
        finally:
            os.chdir(old)

    # ---- fallback ----
    def test_laptop_dies_and_another_continues_from_checkpoint(self):
        a, b = self.laptop("a", words=40, delay=0.05), self.laptop("b", words=40)
        job = self.submit()
        # simulate power loss: the laptop simply never speaks again
        real = a.client.call

        def dying(method, path, *args, **kw):
            if a.dead:
                raise OSError("no power")
            return real(method, path, *args, **kw)

        a.dead, a.client.call = False, dying
        t = threading.Thread(target=a.step)
        t.start()
        self.until(lambda: self.grid._one("SELECT partial_tokens p FROM tasks")["p"] >= 5)
        a.dead = True
        self.assertEqual(b.step(wait=10), "completed")
        r = self.results(job)[0]
        self.assertEqual(r["content"].split(), [f"w{i}" for i in range(1, 41)])
        self.assertEqual(r["interruptions"], 1)
        resumed = [json.loads(x).get("resumed_from_token") for x in
                   (self.dir / "srv/audit.log").read_text().splitlines()]
        self.assertGreaterEqual(max(x or 0 for x in resumed), 5)
        t.join()

    def test_returning_employee_hands_work_over_at_once(self):
        a, b = self.laptop("a", words=100, delay=0.05), self.laptop("b", words=100)
        job = self.submit()
        threading.Timer(0.4, lambda: setattr(a, "snap", BUSY)).start()
        started = time.time()
        self.assertEqual(a.step(), "interrupted")
        self.assertLess(time.time() - started, 1.5)
        self.assertEqual(b.step(), "completed")  # no lease wait
        self.assertEqual(len(self.results(job)[0]["content"].split()), 100)

    def test_shutdown_signal_checkpoints_first(self):
        a = self.laptop(words=100, delay=0.05)
        self.submit()
        threading.Timer(0.5, a.stop.set).start()
        self.assertEqual(a.step(), "interrupted")
        row = self.grid._one("SELECT * FROM tasks")
        self.assertEqual(row["status"], "queued")
        self.assertGreater(row["partial_tokens"], 2)

    def test_server_restart_keeps_jobs_and_running_work(self):
        a = self.laptop(words=40, delay=0.05)
        job = self.submit(2)
        out = []
        t = threading.Thread(target=lambda: out.append(a.step()))
        t.start()
        self.until(lambda: self.grid._one("SELECT 1 FROM tasks WHERE status='running'"))
        self.stop()
        time.sleep(0.5)
        self.start(self.port)
        t.join()
        self.assertEqual(out, ["completed"])
        self.assertEqual([r["status"] for r in self.results(job)], ["completed", "queued"])

    def test_task_that_keeps_failing_is_stopped(self):
        a = self.laptop()
        a.runtime.generate = mock.Mock(side_effect=RuntimeError(SECRET))
        job = self.submit()
        for _ in range(3):
            with self.grid.cond:
                self.grid.db.execute("UPDATE tasks SET excluded='{}'")
            self.assertEqual(a.step(), "failed")
        r = self.results(job)[0]
        self.assertEqual((r["status"], r["error"]), ("failed", "RuntimeError"))

    def test_private_cloud_takes_over_only_when_laptops_do_not(self):
        r = self.laptop("node", pool="reserve")
        job = self.submit()
        self.assertEqual(r.step(), "idle")
        self.grid.cfg["reserve_after_job"] = 0
        self.assertEqual(r.step(), "completed")
        self.assertEqual(self.results(job)[0]["status"], "completed")

    def test_fastest_waiting_laptop_gets_interactive_work(self):
        fast, slow = self.laptop("fast"), self.laptop("slow")
        fast.tok_per_sec, slow.tok_per_sec = 50, 5
        out = {}
        threads = [threading.Thread(target=lambda x=x, n=n: out.update({n: x.step(wait=2)}))
                   for n, x in (("slow", slow), ("fast", fast))]
        for t in threads:
            t.start()
        self.until(lambda: len(self.grid.waiting) == 2)
        self.app.call("POST", "/v1/chat/completions",
                      {"model": "small", "messages": [{"role": "user", "content": "hi"}]})
        for t in threads:
            t.join()
        self.assertEqual(out, {"fast": "completed", "slow": "idle"})

    # ---- data stays inside ----
    def test_restricted_data_only_runs_in_private_cloud(self):
        cleared = self.client(self.key("legal", max_class="restricted"))
        self.refused(403, self.submit, level="restricted")               # key not cleared
        self.refused(403, self.submit, client=cleared, level="restricted")  # no node yet
        a, node = self.laptop("a"), self.laptop("node", pool="reserve")
        self.submit(client=cleared, level="restricted")
        self.assertEqual(a.step(), "idle")
        self.assertEqual(node.step(), "completed")

    def test_leaving_the_vpn_stops_work(self):
        a = self.laptop(words=100, delay=0.05)
        self.submit()
        threading.Timer(0.3, lambda: setattr(a.client, "on_vpn", lambda: False)).start()
        self.assertEqual(a.step(), "interrupted")
        self.assertEqual(a.step(), "off-vpn")

    def test_server_drops_addresses_outside_the_vpn(self):
        self.grid.networks = net.parse_networks(["10.8.0.0/16"])
        self.assertTrue(self.srv.verify_request(None, ("10.8.3.4", 1)))
        for ip in ("8.8.8.8", "192.168.1.20", "10.9.0.1"):
            self.assertFalse(self.srv.verify_request(None, (ip, 1)))

    def test_wrong_server_certificate_is_rejected(self):
        c = Client(f"https://127.0.0.1:{self.port}", "secret", "0" * 64, LAN)
        with self.assertRaises(OSError):
            c.call("GET", "/v1/models")

    def test_proxy_settings_are_ignored(self):
        with mock.patch.dict(os.environ, {"https_proxy": "http://127.0.0.1:1"}):
            self.assertTrue(self.client(self.app.token).call("GET", "/v1/models")["data"])

    def test_forged_and_old_catalogues_are_rejected(self):
        a = self.laptop()
        path = self.dir / "srv/catalog.json"
        good = path.read_text()
        signed = json.loads(good)
        signed["catalog"]["models"]["small"]["sha256"] = "0" * 64
        path.write_text(json.dumps(signed))
        with self.assertRaisesRegex(ValueError, "signature"):
            a.sync_catalog()
        path.write_text(good)
        self.publish(b"weights-v2")
        a.sync_catalog()
        path.write_text(good)
        with self.assertRaisesRegex(ValueError, "older"):
            a.sync_catalog()

    def test_corrupt_download_is_rejected_and_withdrawn_model_removed(self):
        a = self.laptop()
        self.assertEqual(len(list(a.models_dir.iterdir())), 1)
        cli.main(["model", "remove", "small", "--dir", str(self.dir / "srv")])
        a.step()
        self.assertEqual(list(a.models_dir.iterdir()), [])
        self.publish(b"weights-v3")
        for f in (self.dir / "srv/models").iterdir():
            f.write_bytes(b"x" * f.stat().st_size)
        with self.assertRaisesRegex(ValueError, "checksum"):
            a.step()

    def test_laptop_skips_models_that_do_not_fit(self):
        self.publish(b"huge", "huge", 1000)
        self.assertEqual(list(self.laptop().ready), ["small"])

    # ---- control ----
    def test_halt_stops_work_and_resume_continues_it(self):
        a = self.laptop(words=60, delay=0.05)
        job = self.submit()
        threading.Timer(0.5, lambda: self.client(self.admin.token).call("POST", "/admin/halt", {})).start()
        self.assertEqual(a.step(), "interrupted")
        self.assertEqual(a.step(), "halted")
        self.refused(503, self.app.call, "POST", "/v1/chat/completions",
                     {"model": "small", "messages": [{"role": "user", "content": "x"}]})
        self.admin.call("POST", "/admin/resume", {})
        self.assertEqual(a.step(), "completed")
        self.assertEqual(len(self.results(job)[0]["content"].split()), 60)

    def test_quarantine(self):
        a = self.laptop()
        dev = self.admin.call("GET", "/admin/overview")["devices"][0]["id"]
        self.manage("quarantine", dev)
        self.refused(403, a.step)
        self.manage("release", dev)
        self.assertEqual(a.step(), "idle")
        self.manage("remove", dev)
        self.refused(401, a.step)

    def manage(self, action, *ids, **kw):
        return self.admin.call("POST", "/admin/devices", {"action": action, "device_ids": ids, **kw})

    def test_remote_pause_interrupts_and_resume_continues(self):
        a = self.laptop(words=60, delay=0.05)
        dev = self.admin.call("GET", "/admin/overview")["devices"][0]["id"]
        job = self.submit()
        threading.Timer(0.4, lambda: self.grid.manage({"name": "t"}, {
            "action": "pause", "device_ids": [dev]})).start()
        self.assertEqual(a.step(), "interrupted")
        self.assertEqual(a.step(), "paused by Command Center")
        self.manage("resume", dev)
        self.assertEqual(a.step(), "completed")
        self.assertEqual(len(self.results(job)[0]["content"].split()), 60)

    def test_central_rules_can_only_tighten(self):
        a = self.laptop()
        dev = self.admin.call("GET", "/admin/overview")["devices"][0]["id"]
        self.manage("move", dev, group="finance")
        a.snap = Snapshot(True, 600, 64000, True)
        put = lambda rules: self.admin.call("POST", "/admin/rules", {"group": "finance", "rules": rules})
        put({"min_idle_seconds": 60, "cpu_percent": 100})     # looser than the laptop's own rules
        a.step()
        self.assertEqual((a.policy.min_idle_seconds, a.policy.cpu_percent), (300, 50))
        put({"min_idle_seconds": 1200, "cpu_percent": 20})
        self.submit()
        self.assertEqual(a.step(), "interrupted")  # new rules apply before the task starts
        self.assertEqual((a.policy.min_idle_seconds, a.policy.cpu_percent), (1200, 20))
        self.assertEqual(a.step(), "ineligible")
        for bad in ({"require_ac_power": False}, {"cpu_percent": 500}, {"hours": [22]}):
            self.refused(400, put, bad)

    def test_console_data(self):
        self.laptop().step()  # the second check-in reports the downloaded model
        self.submit()
        o = self.admin.call("GET", "/admin/overview")
        self.assertEqual((o["models"][0]["ready_on"], o["jobs"][0]["owner"], o["role"]), (1, "app", "admin"))
        self.assertNotIn(SECRET, json.dumps(o))
        events = [e["event"] for e in self.admin.call("GET", "/admin/audit")["data"]]
        self.assertEqual(events[0], "submitted")
        self.assertNotIn("hash", self.admin.call("GET", "/admin/keys")["data"][0])
        self.assertIn(b"Command Center", self.admin.raw("GET", "/"))

    def test_v02_database_is_upgraded(self):
        with self.grid.cond:
            for c in ("grp", "paused", "tokens"):
                self.grid.db.execute(f"ALTER TABLE devices DROP COLUMN {c}")
            server.migrate(self.grid.db)
        self.laptop()

    def test_cancel_stops_the_laptop(self):
        a = self.laptop(words=100, delay=0.05)
        job = self.submit()
        threading.Timer(0.3, lambda: self.client(self.app.token).call("DELETE", f"/v1/jobs/{job}")).start()
        self.assertEqual(a.step(), "interrupted")
        self.refused(404, self.results, job)

    def test_roles_and_ownership(self):
        job = self.submit()
        other = self.client(self.key("other"))
        self.refused(404, other.call, "GET", f"/v1/jobs/{job}/results")
        self.refused(403, self.app.call, "GET", "/admin/overview")
        viewer = self.client(self.key("audit", role="viewer"))
        self.assertIn(b"eacg_devices_online", viewer.raw("GET", "/metrics"))
        self.refused(403, viewer.call, "POST", "/admin/halt", {})
        self.admin.call("POST", "/admin/keys/revoke", {"name": "other"})
        self.refused(401, other.call, "GET", "/v1/jobs")

    def test_quota(self):
        small = self.client(self.key("tiny", quota=0))
        with self.grid.cond:
            self.grid.db.execute("INSERT INTO usage VALUES('tiny','2000-01-01',99)")
        self.submit(client=small)  # an old day does not count
        with self.grid.cond:
            self.grid.db.execute("INSERT INTO usage VALUES('tiny',?,1)", (self.grid._day(),))
        self.refused(429, self.submit, client=small)

    def test_invite_limits(self):
        token = self.admin.call("POST", "/admin/invites", {"uses": 2})["token"]
        join(token, self.dir / "x")
        join(token, self.dir / "y")
        self.refused(401, join, token, self.dir / "z")

    def test_stale_result_is_rejected(self):
        self.refused(409, self.laptop().client.call, "POST", "/agent/result",
                     {"task_id": "x", "fence": 1, "status": "completed"})

    def test_tampered_audit_log_is_detected(self):
        self.submit()
        log = self.dir / "srv/audit.log"
        log.write_text(log.read_text().replace('"submitted"', '"nothing"'))
        self.assertFalse(verify(log))


class GuardTest(unittest.TestCase):
    def test_policy(self):
        p = Policy(pause_file="/nonexistent")
        self.assertEqual(p.violations(IDLE), [])
        self.assertEqual(len(p.violations(Snapshot(None, None, None, None))), 4)
        call = Snapshot(True, 9999, 64000, True, 0.1, True)
        self.assertEqual(p.violations(call), ["call, presentation or video in progress"])
        build = Snapshot(True, 9999, 64000, True, 0.9, False)
        self.assertEqual(p.violations(build), ["computer is busy"])
        self.assertEqual(p.violations(build, own_load=True), [])
        for hours, hour, ok in (((22, 6), 23, 1), ((22, 6), 5, 1), ((22, 6), 12, 0), ((9, 17), 17, 0)):
            with mock.patch("eacg.policy.time.localtime", return_value=mock.Mock(tm_hour=hour)):
                self.assertEqual(p.tightened({"hours": hours}).violations(IDLE),
                                 [] if ok else ["outside allowed hours"])
        with tempfile.NamedTemporaryFile() as f:
            self.assertEqual(Policy(pause_file=f.name, dedicated=True).violations(BUSY),
                             ["paused by employee"])

    def test_public_networks_are_refused(self):
        for bad in ("0.0.0.0/0", "8.8.8.0/24", "10.0.0.0/7"):
            with self.assertRaises(ValueError):
                net.parse_networks([bad])

    def test_vpn_is_checked_on_the_real_route(self):
        c = Client("https://10.8.0.1:8443", "", "", ["10.8.0.0/16"])
        with mock.patch.object(net, "source_ip", return_value="10.8.0.7"):
            self.assertTrue(c.on_vpn())
        with mock.patch.object(net, "source_ip", return_value="192.168.1.5"):
            self.assertFalse(c.on_vpn())

    def test_plain_http_is_refused(self):
        with self.assertRaises(ValueError):
            Client("http://10.8.0.1", networks=LAN)


class CodingTest(unittest.TestCase):
    def test_patch(self):
        with tempfile.TemporaryDirectory() as d:
            old = os.getcwd()
            os.chdir(d)
            try:
                Path("a.py").write_text("x = 1\ny = 2\n")
                Path("b.py").write_text("z = 3\n")
                items, _, manifest = coding.build("rename", ["a.py", "b.py"])
                self.assertEqual(len(items), 2)
                ok = {"status": "completed", "finish_reason": "stop", "error": None}
                text, problems = coding.patch(manifest, [
                    {**ok, "content": "Sure!\n```python\nx = 10\ny = 2\n```"},
                    {**ok, "content": "no code here"}])
                self.assertIn("-x = 1\n+x = 10\n", text)
                self.assertEqual(len(problems), 1)
                Path("a.py").write_text("changed\n")
                self.assertEqual(len(coding.patch(manifest, [
                    {**ok, "content": "```\nx\n```"}])[1]), 1)
            finally:
                os.chdir(old)


if __name__ == "__main__":
    unittest.main()
