"""The Command Center server: admin console, job API, and the endpoints laptops pull work from.

Jobs live in SQLite, so they survive a server restart. Prompts, partial answers
and results are encrypted before they are written.
"""

import json
import os
import re
import secrets
import sqlite3
import ssl
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import TCPServer
from urllib.parse import parse_qs, urlparse

from cryptography.fernet import Fernet

from . import __version__, security
from .audit import AuditLog
from .net import ApiError, allowed, parse_networks
from .security import sha

CLASSES = ("public", "internal", "restricted")  # restricted: private-cloud nodes only
INTERACTIVE = 100  # priority of /v1/chat/completions; jobs use 1..50
CHUNK = 4 * 2**20
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")

DEFAULTS = {
    "lease_seconds": 30,              # silent this long means the laptop is gone
    "interactive_timeout_seconds": 120,
    "reserve_after_interactive": 3,   # then a private-cloud node may take it
    "reserve_after_job": 900,
    "max_failures": 3,
    "max_losses": 5,                  # a task that keeps killing laptops is stopped
    "max_output_tokens": 4096,
    "max_items": 1000,
    "max_queued": 10000,
    "max_downloads": 10,
    "result_retention_hours": 24,
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS keys(hash TEXT PRIMARY KEY, name TEXT UNIQUE, role TEXT,
  max_class TEXT, quota INTEGER);
CREATE TABLE IF NOT EXISTS invites(hash TEXT PRIMARY KEY, expires REAL, uses INTEGER, pool TEXT,
  grp TEXT DEFAULT 'default');
CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, name TEXT, hash TEXT UNIQUE, pool TEXT,
  quarantined INTEGER DEFAULT 0, hardware TEXT DEFAULT '{}', grp TEXT DEFAULT 'default',
  paused INTEGER DEFAULT 0, version TEXT, last_seen REAL, done INTEGER DEFAULT 0,
  tokens INTEGER DEFAULT 0, problems INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS rules(grp TEXT PRIMARY KEY, body TEXT);
CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, owner TEXT, name TEXT, model TEXT,
  class TEXT, priority INTEGER, created REAL, deadline REAL);
CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY, job TEXT REFERENCES jobs(id) ON DELETE CASCADE,
  idx INTEGER, owner TEXT, model TEXT, class TEXT, priority INTEGER, created REAL, deadline REAL,
  max_tokens INTEGER, temperature REAL, payload BLOB, partial BLOB, partial_tokens INTEGER DEFAULT 0,
  status TEXT DEFAULT 'queued', device TEXT, fence INTEGER DEFAULT 0, failures INTEGER DEFAULT 0,
  losses INTEGER DEFAULT 0, interruptions INTEGER DEFAULT 0, excluded TEXT DEFAULT '{}',
  result BLOB, prompt_tokens INTEGER, completion_tokens INTEGER, finish_reason TEXT,
  error TEXT, finished REAL);
CREATE INDEX IF NOT EXISTS queue ON tasks(status, priority DESC, created);
CREATE INDEX IF NOT EXISTS by_job ON tasks(job, idx);
CREATE TABLE IF NOT EXISTS usage(name TEXT, day TEXT, tokens INTEGER, PRIMARY KEY(name, day));
"""

# central rules per group: name -> (lowest, highest) allowed value
RULES = {"min_idle_seconds": (60, 86400), "min_free_ram_mb": (1024, 1048576),
         "max_cpu_load": (0.05, 1), "cpu_percent": (5, 100)}


def migrate(db):
    """Create tables, and add columns that databases from v0.2 do not have."""
    db.executescript(SCHEMA)
    for table in ("devices", "invites"):
        have = {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
        wanted = re.search(rf"EXISTS {table}\((.*?)\);", SCHEMA, re.S)[1]
        for column in re.split(r",\s*", wanted):
            if column.split()[0] not in have:
                db.execute(f"ALTER TABLE {table} ADD COLUMN {column}")


def check_rules(rules) -> dict:
    out = {}
    for name, value in rules.items():
        if name == "hours":
            ok = isinstance(value, list) and len(value) == 2 and value[0] != value[1] and all(
                type(h) is int and 0 <= h <= 24 for h in value)
        else:
            low, high = RULES.get(name, (1, 0))
            ok = type(value) in (int, float) and low <= value <= high
        if not ok:
            raise ApiError(400, f"invalid rule: {name}")
        out[name] = value
    return out


def init(directory, host, port, networks, cert=None, key=None, listen=None) -> dict:
    """Create a server directory with keys, certificate and an admin credential."""
    d = Path(directory)
    if (d / "server.json").exists():
        raise ValueError(f"{d} is already set up")
    networks = [str(n) for n in parse_networks(networks)]
    d.mkdir(parents=True, exist_ok=True)
    d.chmod(0o700)
    (d / "models").mkdir(exist_ok=True)
    if cert:
        cert_pem, key_pem, pin = Path(cert).read_bytes(), Path(key).read_bytes(), ""
    else:
        cert_pem, key_pem, pin = security.make_certificate(host)
    private, public = security.make_publisher()
    config = {"url": f"https://{host}:{port}", "host": host, "port": port, "networks": networks,
              "pin": pin, "publisher": public, "listen": listen or host, **DEFAULTS}
    admin = secrets.token_urlsafe(32)
    security.write_private(d / "tls.pem", cert_pem)
    security.write_private(d / "tls.key", key_pem)
    security.write_private(d / "data.key", Fernet.generate_key())
    security.write_private(d / "publisher.key", private)
    security.write_private(d / "catalog.json", json.dumps(
        security.sign_catalog({"version": 0, "models": {}}, private)))
    db = sqlite3.connect(d / "grid.db")
    db.executescript(SCHEMA)
    db.execute("INSERT INTO keys VALUES(?,?,?,?,?)", (sha(admin), "admin", "admin", "public", 0))
    db.commit()
    db.close()
    security.write_private(d / "admin.json", json.dumps(
        {"url": config["url"], "token": admin, "pin": pin, "networks": networks}))
    security.write_private(d / "server.json", json.dumps(config, indent=2))
    return config


class Grid:
    def __init__(self, directory):
        self.dir = Path(directory)
        self.cfg = {**DEFAULTS, **json.loads((self.dir / "server.json").read_text())}
        self.networks = parse_networks(self.cfg["networks"])
        data_key = os.environ.get("EACG_DATA_KEY") or (self.dir / "data.key").read_bytes()
        self.box = Fernet(data_key)
        self.audit = AuditLog(self.dir / "audit.log")
        self.cond = threading.Condition()
        self.db = sqlite3.connect(self.dir / "grid.db", check_same_thread=False,
                                  isolation_level=None)
        os.chmod(self.dir / "grid.db", 0o600)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;"
                              "PRAGMA secure_delete=ON; PRAGMA foreign_keys=ON;")
        migrate(self.db)
        self.halted = bool(self._one("SELECT 1 FROM meta WHERE k='halted'"))
        self.live = {}      # device id -> latest report
        self.waiting = {}   # device id -> its open poll
        self.downloads = threading.BoundedSemaphore(self.cfg["max_downloads"])
        # laptops that kept working through a restart get a full lease to check in
        now = time.time()
        self.seen = {r["id"]: now for r in self._all("SELECT id FROM tasks WHERE status='running'")}
        self.closed = threading.Event()
        threading.Thread(target=self._sweep_forever, daemon=True).start()

    def close(self):
        self.closed.set()
        with self.cond:
            self.cond.notify_all()
            self.db.close()

    # ---- storage helpers (call with self.cond held) ----
    def _all(self, sql, *args):
        return self.db.execute(sql, args).fetchall()

    def _one(self, sql, *args):
        return self.db.execute(sql, args).fetchone()

    def _seal(self, value):
        return self.box.encrypt(json.dumps(value).encode())

    def _open(self, blob):
        return json.loads(self.box.decrypt(blob)) if blob else None

    def catalog(self) -> dict:
        return json.loads((self.dir / "catalog.json").read_text())

    # ---- authentication ----
    def actor(self, token: str, *roles) -> dict:
        with self.cond:
            row = self._one("SELECT * FROM keys WHERE hash=?", sha(token))
        if not row:
            raise ApiError(401, "unknown key")
        if row["role"] not in roles:
            raise ApiError(403, f"needs role: {' or '.join(roles)}")
        return dict(row)

    def device(self, token: str) -> dict:
        with self.cond:
            row = self._one("SELECT * FROM devices WHERE hash=?", sha(token))
        if not row:
            raise ApiError(401, "unknown device")
        if row["quarantined"]:
            raise ApiError(403, "device quarantined")
        return dict(row)

    # ---- administration ----
    def create_key(self, actor, body) -> dict:
        name, role = str(body["name"]), body.get("role", "client")
        max_class, quota = body.get("max_class", "internal"), int(body.get("quota", 2_000_000))
        if not NAME.fullmatch(name) or role not in ("client", "viewer", "admin") \
                or max_class not in CLASSES:
            raise ApiError(400, "invalid name, role or max_class")
        token = secrets.token_urlsafe(32)
        with self.cond:
            try:
                self.db.execute("INSERT INTO keys VALUES(?,?,?,?,?)",
                                (sha(token), name, role, max_class, quota))
            except sqlite3.IntegrityError:
                raise ApiError(409, "a key with this name exists") from None
        self.audit.write("key_created", actor=actor["name"], name=name, role=role)
        return {"key": token}

    def revoke_key(self, actor, body) -> dict:
        if body["name"] == actor["name"]:
            raise ApiError(400, "cannot revoke the key you are using")
        with self.cond:
            if not self.db.execute("DELETE FROM keys WHERE name=?", (body["name"],)).rowcount:
                raise ApiError(404, "no such key")
        self.audit.write("key_revoked", actor=actor["name"], name=body["name"])
        return {"revoked": body["name"]}

    def invite(self, actor, body) -> dict:
        uses, hours = int(body.get("uses", 1)), float(body.get("hours", 24))
        pool, group = body.get("pool", "laptop"), str(body.get("group", "default"))
        if not NAME.fullmatch(group) or pool not in ("laptop", "reserve") or not 1 <= uses <= 10000 or not 0 < hours <= 720:
            raise ApiError(400, "invalid invite")
        code = secrets.token_urlsafe(24)
        with self.cond:
            self.db.execute("INSERT INTO invites(hash,expires,uses,pool,grp) VALUES(?,?,?,?,?)",
                            (sha(code), time.time() + hours * 3600, uses, pool, group))
        self.audit.write("invited", actor=actor["name"], uses=uses, pool=pool, group=group)
        return {"token": security.pack("join", {
            "url": self.cfg["url"], "code": code, "pin": self.cfg["pin"],
            "networks": self.cfg["networks"], "publisher": self.cfg["publisher"], "pool": pool})}

    def set_halt(self, actor, halted: bool) -> dict:
        with self.cond:
            self.halted = halted
            if halted:
                self.db.execute("INSERT OR REPLACE INTO meta VALUES('halted','1')")
                for t in self._all("SELECT * FROM tasks WHERE status IN ('queued','running')"):
                    if t["priority"] == INTERACTIVE:
                        self._finish(t, "failed", error="halted by administrator")
                    elif t["status"] == "running":
                        self._release(t, "interruptions", "halted")
            else:
                self.db.execute("DELETE FROM meta WHERE k='halted'")
            self.cond.notify_all()
        self.audit.write("halt" if halted else "resume", actor=actor["name"])
        return {"halted": halted}

    def manage(self, actor, body) -> dict:
        """One action on one or many computers."""
        action, ids = body["action"], list(body["device_ids"])
        change = {"pause": "paused=1", "resume": "paused=0", "quarantine": "quarantined=1",
                  "release": "quarantined=0"}.get(action)
        group = str(body.get("group", ""))
        if action not in ("move", "remove") and not change or len(ids) > 10000 \
                or action == "move" and not NAME.fullmatch(group):
            raise ApiError(400, "invalid action")
        with self.cond:
            known = {r["id"] for r in self._all("SELECT id FROM devices")}
            if not ids or not known.issuperset(ids):
                raise ApiError(404, "no such device")
            for i in ids:
                if action in ("pause", "quarantine", "remove"):
                    for t in self._all("SELECT * FROM tasks WHERE status='running' AND device=?", i):
                        self._release(t, "interruptions", f"device {action}")
                if action == "remove":
                    self.db.execute("DELETE FROM devices WHERE id=?", (i,))
                    self.live.pop(i, None)
                elif action == "move":
                    self.db.execute("UPDATE devices SET grp=? WHERE id=?", (group, i))
                else:
                    self.db.execute(f"UPDATE devices SET {change} WHERE id=?", (i,))
            self.cond.notify_all()
        for i in ids:
            self.audit.write(action, actor=actor["name"], device=i, **({"group": group} if group else {}))
        return {"changed": len(ids)}

    def _rules(self, group) -> dict:
        row = self._one("SELECT body FROM rules WHERE grp=?", group)
        return json.loads(row["body"]) if row else {}

    def set_rules(self, actor, body) -> dict:
        """Central rules. Laptops apply them only where they are stricter than their own."""
        group = str(body["group"])
        if not NAME.fullmatch(group):
            raise ApiError(400, "invalid group name")
        rules = check_rules(body["rules"])
        with self.cond:
            self.db.execute("INSERT OR REPLACE INTO rules VALUES(?,?)", (group, json.dumps(rules)))
        self.audit.write("rules_changed", actor=actor["name"], group=group, rules=rules)
        return {"group": group, "rules": rules}

    def keys(self) -> list:
        with self.cond:
            return [dict(r) for r in self._all(
                "SELECT k.name, k.role, k.max_class, k.quota, COALESCE(u.tokens,0) used_today "
                "FROM keys k LEFT JOIN usage u ON u.name=k.name AND u.day=? ORDER BY k.name", self._day())]

    def overview(self) -> dict:
        now = time.time()
        catalog = self.catalog()["catalog"]["models"]
        with self.cond:
            running = {r["device"] for r in self._all(
                "SELECT device FROM tasks WHERE status='running'")}
            devices = []
            for d in self._all("SELECT * FROM devices ORDER BY name"):
                live = self.live.get(d["id"], {})
                last = max(live.get("last_seen", 0), d["last_seen"] or 0)
                online = now - live.get("last_seen", 0) < 60
                state = ("quarantined" if d["quarantined"] else "offline" if not online
                         else "paused" if d["paused"] else "working" if d["id"] in running
                         else "ready" if live.get("eligible") else "in use")
                devices.append({
                    "id": d["id"], "name": d["name"], "pool": d["pool"], "group": d["grp"],
                    "state": state, "paused": bool(d["paused"]), "last_seen": last or None,
                    "version": d["version"], "reasons": live.get("reasons", []),
                    "hardware": json.loads(d["hardware"]), "models": live.get("models", []),
                    "tok_per_sec": live.get("tok_per_sec", 0), "rtt_ms": live.get("rtt_ms"),
                    "done": d["done"], "tokens": d["tokens"], "problems": d["problems"]})
            tasks = {r["status"]: r["n"] for r in self._all(
                "SELECT status, COUNT(*) n FROM tasks GROUP BY status")}
            tokens = self._one("SELECT COALESCE(SUM(tokens),0) n FROM usage WHERE day=?",
                               self._day())["n"]
            jobs = [{"owner": j["owner"], "class": j["class"], **self._status(j)} for j in self._all(
                "SELECT * FROM jobs WHERE priority<? ORDER BY created DESC LIMIT 50", INTERACTIVE)]
            groups = {r["grp"]: json.loads(r["body"]) for r in self._all("SELECT * FROM rules")}
            waiting = {r["model"] for r in self._all(
                "SELECT DISTINCT model FROM tasks WHERE status='queued'")}
        for d in devices:
            groups.setdefault(d["group"], {})
        groups.setdefault("default", {})
        usable = [d for d in devices if d["state"] in ("ready", "working")]
        models = [{"name": n, "size": m["size"], "min_ram_mb": m["min_ram_mb"], "sha256": m["sha256"],
                   "ready_on": sum(n in d["models"] for d in devices if d["state"] != "offline")}
                  for n, m in sorted(catalog.items())]
        alerts = [f"Jobs are waiting for {m}, but no online computer has it" for m in sorted(waiting)
                  if not any(m in d["models"] for d in usable)]
        if not catalog:
            alerts.append("No model is approved yet")
        old = sum(bool(d["version"]) and d["version"] != __version__ for d in devices)
        if old:
            alerts.append(f"{old} computer(s) run a different app version than this server")
        shaky = [d["name"] for d in devices if d["problems"] >= 5 and d["problems"] > d["done"] / 10]
        if shaky:
            alerts.append("Often failing or disconnecting: " + ", ".join(shaky[:5]))
        return {"halted": self.halted, "version": __version__, "networks": self.cfg["networks"],
                "devices": devices, "tasks": tasks, "tokens_today": tokens, "jobs": jobs,
                "groups": groups, "models": models, "alerts": alerts,
                "capacity": {"enrolled": len(devices),
                             "online": sum(d["state"] not in ("offline", "quarantined") for d in devices),
                             "usable": len(usable),
                             "measured_tok_per_sec": round(sum(d["tok_per_sec"] for d in usable), 1)}}

    def metrics(self) -> str:
        o = self.overview()
        lines = [f"eacg_halted {int(o['halted'])}", f"eacg_tokens_today {o['tokens_today']}"]
        lines += [f"eacg_devices_{k} {v}" for k, v in o["capacity"].items()]
        lines += [f'eacg_tasks{{status="{k}"}} {v}' for k, v in o["tasks"].items()]
        return "\n".join(lines) + "\n"

    # ---- laptop side ----
    def enroll(self, body) -> dict:
        with self.cond:
            code = sha(str(body["code"]))
            row = self._one("SELECT * FROM invites WHERE hash=? AND uses>0 AND expires>?",
                            code, time.time())
            if not row:
                raise ApiError(401, "invite is invalid, used up or expired")
            self.db.execute("UPDATE invites SET uses=uses-1 WHERE hash=?", (code,))
            device_id, token = str(uuid.uuid4()), secrets.token_urlsafe(32)
            self.db.execute("INSERT INTO devices(id,name,hash,pool,grp) VALUES(?,?,?,?,?)",
                            (device_id, str(body.get("name", ""))[:100], sha(token), row["pool"], row["grp"]))
        self.audit.write("enrolled", device=device_id, pool=row["pool"])
        return {"device_id": device_id, "token": token}

    def poll(self, dev: dict, body: dict, wait: float) -> dict:
        device_id = dev["id"]
        version = self.catalog()["catalog"]["version"]
        me = {"eligible": bool(body.get("eligible")), "pool": dev["pool"],
              "reasons": [str(r)[:100] for r in body.get("reasons", [])[:10]],
              "models": sorted(str(m) for m in body.get("models", [])[:20]),
              "tok_per_sec": float(body.get("tok_per_sec") or 0), "rtt_ms": body.get("rtt_ms"),
              "last_seen": time.time()}
        if body.get("catalog_version", version) != version:
            wait = 0  # let the laptop fetch the new catalogue first
        deadline = time.time() + wait
        with self.cond:
            self.live[device_id] = me
            hardware = json.dumps(body.get("hardware", {}))
            version_seen = str(body.get("version", ""))[:20]
            if len(hardware) > 2000:
                raise ApiError(400, "hardware report too large")
            if hardware != dev["hardware"] or version_seen != dev["version"] \
                    or me["last_seen"] - (dev["last_seen"] or 0) > 300:
                self.db.execute("UPDATE devices SET hardware=?, version=?, last_seen=? WHERE id=?",
                                (hardware, version_seen, me["last_seen"], device_id))
            rules = self._rules(dev["grp"])
            if me["eligible"]:
                self.waiting[device_id] = me
            try:
                while not self.closed.is_set():
                    if me["eligible"] and not self.halted:
                        task = self._pick(device_id, me)
                        if task:
                            return {"halt": False, "catalog_version": version, "rules": rules,
                                    "task": self._assign(task, device_id)}
                    left = deadline - time.time()
                    if left <= 0:
                        break
                    self.cond.wait(left)
                return {"halt": self.halted, "catalog_version": version, "rules": rules,
                        "paused": bool(dev["paused"]), "task": None}
            finally:
                if self.waiting.get(device_id) is me:
                    del self.waiting[device_id]
                    if self._one("SELECT 1 FROM tasks WHERE status='queued' AND priority=?",
                                 INTERACTIVE):
                        self.cond.notify_all()  # others may have been deferring to us

    def _pick(self, device_id, me):
        if not me["models"]:
            return None
        if not self._one("SELECT 1 FROM devices WHERE id=? AND quarantined=0 AND paused=0", device_id):
            return None
        now = time.time()
        marks = ",".join("?" * len(me["models"]))
        if me["pool"] == "reserve":
            # private cloud: restricted work at once, other work only when laptops did not take it
            rule = "AND (class='restricted' OR created < CASE WHEN priority=? THEN ? ELSE ? END)"
            extra = (INTERACTIVE, now - self.cfg["reserve_after_interactive"],
                     now - self.cfg["reserve_after_job"])
        else:
            rule, extra = "AND class!='restricted'", ()
        for t in self._all(
                f"SELECT * FROM tasks WHERE status='queued' AND model IN ({marks}) {rule} "
                "ORDER BY priority DESC, created, idx LIMIT 20", *me["models"], *extra):
            excluded = json.loads(t["excluded"])
            if excluded.get(device_id, 0) > now:
                continue
            if t["priority"] == INTERACTIVE and any(
                    o["pool"] == me["pool"] and o["tok_per_sec"] > me["tok_per_sec"]
                    and t["model"] in o["models"] and excluded.get(i, 0) <= now
                    for i, o in self.waiting.items()):
                continue  # someone is waiting: leave it to the fastest idle laptop
            return t
        return None

    def _assign(self, t, device_id) -> dict:
        self.db.execute("UPDATE tasks SET status='running', device=?, fence=fence+1 WHERE id=?",
                        (device_id, t["id"]))
        self.seen[t["id"]] = time.time()
        self.audit.write("assigned", task=t["id"], device=device_id, attempt=t["fence"] + 1,
                         resumed_from_token=t["partial_tokens"])
        return {"id": t["id"], "fence": t["fence"] + 1, "model": t["model"],
                "messages": self._open(t["payload"]), "partial": self._open(t["partial"]) or "",
                "partial_tokens": t["partial_tokens"], "max_tokens": t["max_tokens"],
                "temperature": t["temperature"], "lease": self.cfg["lease_seconds"]}

    def _owned(self, device_id, body):
        return self._one("SELECT * FROM tasks WHERE id=? AND device=? AND fence=? AND status='running'",
                         str(body["task_id"]), device_id, int(body["fence"]))

    def _checkpoint(self, t, body):
        """Keep the text generated so far, so another laptop can carry on from it."""
        partial, tokens = body.get("partial"), int(body.get("partial_tokens") or 0)
        if isinstance(partial, str) and t["partial_tokens"] < tokens < t["max_tokens"]:
            self.db.execute("UPDATE tasks SET partial=?, partial_tokens=? WHERE id=?",
                            (self._seal(partial), tokens, t["id"]))

    def check(self, dev, body) -> dict:
        with self.cond:
            t = self._owned(dev["id"], body)
            self.live.setdefault(dev["id"], {"eligible": True})["last_seen"] = time.time()
            if t:
                self.seen[t["id"]] = time.time()
                self._checkpoint(t, body)
            return {"cancel": self.halted or t is None}

    def result(self, dev, body) -> dict:
        with self.cond:
            t = self._owned(dev["id"], body)
            if not t:
                self.audit.write("stale_result_rejected", device=dev["id"])
                raise ApiError(409, "assignment superseded or cancelled")
            if body.get("status") == "completed":
                pt, ct = (max(0, int(body.get(k) or 0)) for k in ("prompt_tokens", "completion_tokens"))
                self.db.execute("INSERT INTO usage VALUES(?,?,?) ON CONFLICT(name,day) "
                                "DO UPDATE SET tokens=tokens+excluded.tokens",
                                (t["owner"], self._day(), pt + ct))
                self.db.execute("UPDATE devices SET done=done+1, tokens=tokens+? WHERE id=?",
                                (ct, dev["id"]))
                self._finish(t, "completed", result=self._seal(str(body.get("content", ""))),
                             prompt_tokens=pt, completion_tokens=ct,
                             finish_reason="length" if body.get("finish_reason") == "length" else "stop")
            else:
                self._checkpoint(t, body)
                kind = "interruptions" if body.get("status") == "interrupted" else "failures"
                self._release(t, kind, str(body.get("error", "failed"))[:100])
        return {"accepted": True}

    def _release(self, t, kind, reason):
        """Put a task back in the queue. Only failures and lost laptops use up attempts."""
        self.audit.write("released", task=t["id"], device=t["device"], kind=kind, reason=reason)
        count = t[kind] + 1
        limit = {"failures": self.cfg["max_failures"], "losses": self.cfg["max_losses"]}.get(kind)
        self.db.execute(f"UPDATE tasks SET {kind}=? WHERE id=?", (count, t["id"]))
        if kind != "interruptions":
            self.db.execute("UPDATE devices SET problems=problems+1 WHERE id=?", (t["device"],))
        if limit and count >= limit:
            self._finish(t, "failed", error=reason)
            return
        excluded = json.loads(t["excluded"])
        if kind != "interruptions":
            excluded[t["device"]] = time.time() + 60  # let a different laptop try first
        self.db.execute("UPDATE tasks SET status='queued', device=NULL, excluded=? WHERE id=?",
                        (json.dumps(excluded), t["id"]))
        self.seen.pop(t["id"], None)
        self.cond.notify_all()

    def _finish(self, t, status, **fields):
        fields.update(status=status, payload=None, partial=None, finished=time.time())
        names = ", ".join(f"{k}=?" for k in fields)
        self.db.execute(f"UPDATE tasks SET {names} WHERE id=?", (*fields.values(), t["id"]))
        self.seen.pop(t["id"], None)
        self.audit.write(status, task=t["id"], device=t["device"],
                         tokens=fields.get("completion_tokens"), error=fields.get("error"))
        self.cond.notify_all()

    def _sweep_forever(self):
        while not self.closed.wait(1):
            with self.cond:
                if not self.closed.is_set():
                    self._sweep()

    def _sweep(self):
        now = time.time()
        for t in self._all("SELECT * FROM tasks WHERE status='running'"):
            if now - self.seen.setdefault(t["id"], now) > self.cfg["lease_seconds"]:
                self._release(t, "losses", "laptop stopped responding")
        for t in self._all("SELECT * FROM tasks WHERE status IN ('queued','running') AND deadline<?", now):
            self._finish(t, "failed", error="deadline passed")
        self.db.execute(
            "DELETE FROM jobs WHERE id IN (SELECT job FROM tasks GROUP BY job "
            "HAVING COUNT(finished)=COUNT(*) AND MAX(finished)<?)",
            (now - self.cfg["result_retention_hours"] * 3600,))
        if self.waiting and self._one("SELECT 1 FROM tasks WHERE status='queued'"):
            self.cond.notify_all()  # waits for reserve nodes and exclusions may have ended

    # ---- client side ----
    @staticmethod
    def _day():
        return time.strftime("%Y-%m-%d", time.gmtime())  # quotas reset at 00:00 UTC

    def submit(self, key, body, classification, interactive=False) -> str:
        if classification not in CLASSES or \
                CLASSES.index(classification) > CLASSES.index(key["max_class"]):
            raise ApiError(403, "this key is not cleared for that data classification")
        model = body.get("model")
        if model not in self.catalog()["catalog"]["models"]:
            raise ApiError(404, "model not in the approved catalogue")
        items = body.get("items") or [{"messages": body.get("messages")}]
        if not isinstance(items, list) or len(items) > self.cfg["max_items"]:
            raise ApiError(400, f"items must be a list of at most {self.cfg['max_items']}")
        max_tokens, temperature = body.get("max_tokens", 512), body.get("temperature", 0.2)
        if type(max_tokens) is not int or not 0 < max_tokens <= self.cfg["max_output_tokens"]:
            raise ApiError(400, f"max_tokens must be 1..{self.cfg['max_output_tokens']}")
        if type(temperature) not in (int, float) or not 0 <= temperature <= 2:
            raise ApiError(400, "temperature must be 0..2")
        payloads = []
        for item in items:
            messages = item.get("messages") if isinstance(item, dict) else None
            if not isinstance(messages, list) or not messages or not all(
                    isinstance(m, dict) and m.get("role") in ("system", "user", "assistant")
                    and isinstance(m.get("content"), str) for m in messages):
                raise ApiError(400, "messages must be role/content text pairs")
            # rebuilt, so no unexpected field reaches a laptop
            payloads.append([{"role": m["role"], "content": m["content"]} for m in messages])
        now = time.time()
        if interactive:
            priority, deadline = INTERACTIVE, now + self.cfg["interactive_timeout_seconds"]
        else:
            priority, hours = int(body.get("priority", 10)), float(body.get("deadline_hours", 24))
            if not 1 <= priority <= 50 or not 0 < hours <= 168:
                raise ApiError(400, "priority must be 1..50 and deadline_hours at most 168")
            deadline = now + hours * 3600
        sealed = [self._seal(p) for p in payloads]
        job_id = str(uuid.uuid4())
        with self.cond:
            if interactive and self.halted:
                raise ApiError(503, "grid halted by administrator")
            if classification == "restricted" and not self._one(
                    "SELECT 1 FROM devices WHERE pool='reserve' AND quarantined=0"):
                raise ApiError(403, "restricted data needs a private-cloud node; none is enrolled")
            used = self._one("SELECT tokens FROM usage WHERE name=? AND day=?", key["name"], self._day())
            if used and used["tokens"] >= key["quota"]:
                raise ApiError(429, "daily token quota used up")
            queued = self._one("SELECT COUNT(*) n FROM tasks WHERE status='queued'")["n"]
            if queued + len(items) > self.cfg["max_queued"]:
                raise ApiError(429, "queue full")
            self.db.execute("BEGIN")
            self.db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?)",
                            (job_id, key["name"], str(body.get("name", ""))[:100], model,
                             classification, priority, now, deadline))
            self.db.executemany(
                "INSERT INTO tasks(id,job,idx,owner,model,class,priority,created,deadline,"
                "max_tokens,temperature,payload) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                [(str(uuid.uuid4()), job_id, i, key["name"], model, classification, priority, now,
                  deadline, max_tokens, temperature, s) for i, s in enumerate(sealed)])
            self.db.execute("COMMIT")
            self.cond.notify_all()
        self.audit.write("submitted", job=job_id, client=key["name"], items=len(items),
                         model=model, classification=classification)
        return job_id

    def complete(self, key, body, classification) -> dict:
        if body.get("stream"):
            raise ApiError(400, "streaming is not supported; use /v1/jobs for long work")
        if "items" in body:
            raise ApiError(400, "use /v1/jobs for several items")
        job = self.submit(key, body, classification, interactive=True)
        with self.cond:
            while True:
                t = self._one("SELECT * FROM tasks WHERE job=?", job)
                if t["status"] in ("completed", "failed") or self.closed.is_set():
                    break
                self.cond.wait(5)
            content = self._open(t["result"])
            self.db.execute("DELETE FROM jobs WHERE id=?", (job,))
        if t["status"] != "completed":
            raise ApiError(503, t["error"] or "server stopping")
        pt, ct = t["prompt_tokens"], t["completion_tokens"]
        return {"id": "chatcmpl-" + job, "object": "chat.completion", "created": int(t["created"]),
                "model": t["model"],
                "choices": [{"index": 0, "finish_reason": t["finish_reason"],
                             "message": {"role": "assistant", "content": content}}],
                "usage": {"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct}}

    def _job(self, key, job_id):
        row = self._one("SELECT * FROM jobs WHERE id=? AND owner=?", job_id, key["name"])
        if not row:
            raise ApiError(404, "no such job")
        return row

    def _status(self, j) -> dict:
        counts = {r["status"]: r["n"] for r in self._all(
            "SELECT status, COUNT(*) n FROM tasks WHERE job=? GROUP BY status", j["id"])}
        active = counts.get("queued", 0) + counts.get("running", 0)
        return {"id": j["id"], "name": j["name"], "model": j["model"], "created": j["created"],
                "deadline": j["deadline"], "status": "in_progress" if active else "finished",
                "items": counts}

    def jobs(self, key) -> dict:
        with self.cond:
            return {"data": [self._status(j) for j in self._all(
                "SELECT * FROM jobs WHERE owner=? ORDER BY created DESC LIMIT 100", key["name"])]}

    def job(self, key, job_id) -> dict:
        with self.cond:
            return self._status(self._job(key, job_id))

    def results(self, key, job_id) -> dict:
        with self.cond:
            self._job(key, job_id)
            return {"data": [{
                "index": t["idx"], "status": t["status"], "content": self._open(t["result"]),
                "finish_reason": t["finish_reason"], "error": t["error"],
                "interruptions": t["interruptions"] + t["losses"]} for t in self._all(
                "SELECT * FROM tasks WHERE job=? ORDER BY idx", job_id)]}

    def cancel(self, key, job_id) -> dict:
        with self.cond:
            self._job(key, job_id)
            self.db.execute("DELETE FROM jobs WHERE id=?", (job_id,))  # laptops stop at next check
        self.audit.write("cancelled", job=job_id, client=key["name"])
        return {"deleted": job_id}

    def model_chunk(self, name, offset) -> bytes:
        spec = self.catalog()["catalog"]["models"].get(name)
        if not spec:
            raise ApiError(404, "no such model")
        if not self.downloads.acquire(blocking=False):
            raise ApiError(503, "too many downloads, try again shortly")
        try:
            with (self.dir / "models" / spec["sha256"]).open("rb") as f:
                f.seek(offset)
                return f.read(CHUNK)
        finally:
            self.downloads.release()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    timeout = 60

    def log_message(self, *args):
        pass  # request lines stay out of logs

    def _send(self, status, data, kind="application/json"):
        if self.unread:
            self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if self.close_connection:
            self.send_header("Connection", "close")
        if kind.startswith("text/html"):
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; "
                             "script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def _body(self, limit=5_000_000) -> dict:
        """Read the body. Called only after the caller has been authenticated."""
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 <= length <= limit:
            raise ApiError(413, "body too large")
        raw = self.rfile.read(length)
        self.unread = False
        body = json.loads(raw or b"{}")
        if not isinstance(body, dict):
            raise ApiError(400, "body must be a JSON object")
        return body

    def _handle(self):
        self.unread = bool(self.headers.get("Transfer-Encoding")) or \
            self.headers.get("Content-Length", "0") != "0"
        try:
            out = self._route()
            if isinstance(out, tuple):
                self._send(200, *out)
            else:
                self._send(200, json.dumps(out).encode())
        except ApiError as e:
            self._send(e.status, json.dumps({"error": str(e)}).encode())
        except (ValueError, TypeError, KeyError, AttributeError):
            self._send(400, b'{"error": "malformed request"}')

    do_GET = do_POST = do_DELETE = _handle

    def _route(self):
        g, url = self.server.grid, urlparse(self.path)
        path, route = url.path, (self.command, url.path)
        token = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        if route == ("GET", "/"):
            return (Path(__file__).with_name("console.html").read_bytes(), "text/html; charset=utf-8")
        if path.startswith("/v1/"):
            key = g.actor(token, "client")
            level = self.headers.get("X-Data-Classification", "internal")
            if route == ("GET", "/v1/models"):
                return {"object": "list", "data": [
                    {"id": m, "object": "model"} for m in sorted(g.catalog()["catalog"]["models"])]}
            if route == ("POST", "/v1/chat/completions"):
                return g.complete(key, self._body(), level)
            if route == ("POST", "/v1/jobs"):
                return {"id": g.submit(key, self._body(20_000_000), level)}
            if route == ("GET", "/v1/jobs"):
                return g.jobs(key)
            m = re.fullmatch(r"/v1/jobs/([0-9a-f-]{36})(/results)?", path)
            if m and self.command == "GET":
                return (g.results if m[2] else g.job)(key, m[1])
            if m and self.command == "DELETE" and not m[2]:
                return g.cancel(key, m[1])
        elif self.command == "GET" and path in ("/admin/overview", "/admin/audit", "/admin/keys",
                                                "/metrics"):
            role = g.actor(token, "viewer", "admin")["role"]
            if path == "/metrics":
                return g.metrics().encode(), "text/plain"
            if path == "/admin/overview":
                return {**g.overview(), "role": role}
            return {"data": g.audit.tail(200) if path == "/admin/audit" else g.keys()}
        elif path.startswith("/admin/") and self.command == "POST":
            who = g.actor(token, "admin")
            body = self._body()
            if path in ("/admin/halt", "/admin/resume"):
                return g.set_halt(who, path == "/admin/halt")
            action = {"/admin/invites": g.invite, "/admin/devices": g.manage,
                      "/admin/rules": g.set_rules,
                      "/admin/keys": g.create_key, "/admin/keys/revoke": g.revoke_key}.get(path)
            if action:
                return action(who, body)
        elif route == ("POST", "/agent/enroll"):
            return g.enroll(self._body(10_000))
        elif path.startswith("/agent/"):
            dev = g.device(token)
            if route == ("POST", "/agent/poll"):
                body = self._body()
                return g.poll(dev, body, min(float(body.get("wait", 0)), 25))
            if route == ("POST", "/agent/check"):
                return g.check(dev, self._body())
            if route == ("POST", "/agent/result"):
                return g.result(dev, self._body())
            if route == ("GET", "/agent/catalog"):
                return g.catalog()
            if route == ("GET", "/agent/model"):
                q = parse_qs(url.query)
                return (g.model_chunk(q["name"][0], max(0, int(q["offset"][0]))),
                        "application/octet-stream")
        raise ApiError(404, "not found")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256

    def verify_request(self, request, client_address):
        """Drop anyone outside the VPN before TLS or any parsing."""
        return allowed(client_address[0], self.grid.networks)

    def server_bind(self):
        TCPServer.server_bind(self)  # skips HTTPServer's slow reverse DNS lookup
        self.server_name, self.server_port = self.server_address[:2]

    def handle_error(self, request, client_address):
        pass  # dropped connections are normal when laptops sleep


def make_server(grid, port=None):
    host = grid.cfg.get("listen", grid.cfg["host"])
    server = Server((host, grid.cfg["port"] if port is None else port), Handler, False)
    server.grid = grid
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(grid.dir / "tls.pem", grid.dir / "tls.key")
    server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    server.server_bind()
    server.server_activate()
    return server
