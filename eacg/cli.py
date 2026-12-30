"""The two apps: eacg-center (Command Center) and eacg-agent (Endpoint app)."""

import argparse
import json
import os
import platform
import plistlib
import shlex
import subprocess
import sys
import time
from pathlib import Path

from . import __version__, agent, coding, runtime, security, sensors, server
from .net import ApiError, Client, allowed, parse_networks, source_ip

HOME = Path(os.environ.get("EACG_HOME", "~/.eacg")).expanduser()


def die(message):
    raise SystemExit(f"error: {message}")


def load_client(path) -> Client:
    if not Path(path).exists():
        die(f"{path} not found; run this in the Command Center, or sign in first with `eacg-agent login`")
    c = json.loads(Path(path).read_text())
    return Client(c["url"], c["token"], c["pin"], c["networks"])


def admin(a) -> Client:
    return load_client(Path(a.dir) / "admin.json")


def user() -> Client:
    return load_client(HOME / "client.json")


# ---- server ----
def cmd_server(a):
    d = Path(a.dir)
    first = not (d / "server.json").exists()
    if first:
        if not a.vpn:
            die("first start needs --vpn (or EACG_VPN), for example --vpn 10.8.0.0/16")
        a.vpn = [n for v in a.vpn for n in v.split(",")]
        nets = parse_networks(a.vpn)
        host = a.host or source_ip(str(nets[0].network_address + 1))
        if not a.host and not (host and allowed(host, nets)):
            die("this computer has no address in that network; connect the VPN or pass --host")
        server.init(d, host, a.port, a.vpn, a.tls_cert, a.tls_key, a.listen)
    grid = server.Grid(d)
    srv = server.make_server(grid)
    print(f"EACG Command Center {__version__}: {grid.cfg['url']}")
    print(f"accepting connections only from: {', '.join(grid.cfg['networks'])}")
    if grid.halted:
        print("NOTE: the grid is halted; run `eacg-center resume`")
    if first:
        print("Open that address and sign in with the key from: eacg-center admin-key")
        print("Then approve a model: eacg-center model add FILE.gguf --name small --min-ram-gb 6")
    sys.stdout.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        grid.close()


def cmd_admin_key(a):
    print(admin(a).token)


def cmd_health(a):
    admin(a).call("GET", "/admin/keys", timeout=5)
    print("ok")


def cmd_model(a):
    d = Path(a.dir)
    key = Path(a.publisher_key or d / "publisher.key").read_bytes()
    catalog = json.loads((d / "catalog.json").read_text())["catalog"]
    if a.action == "remove":
        if catalog["models"].pop(a.target, None) is None:
            die("no such model")
    else:
        name = a.name or Path(a.target).stem
        if not server.NAME.fullmatch(name):
            die("name may use letters, digits, dot, dash and underscore")
        digest = runtime.file_sha256(a.target)
        dest = d / "models" / digest
        if not dest.exists():
            tmp = dest.with_suffix(".tmp")
            with open(a.target, "rb") as src, open(tmp, "wb") as out:
                while chunk := src.read(2**22):
                    out.write(chunk)
            tmp.replace(dest)
        catalog["models"][name] = {"sha256": digest, "size": dest.stat().st_size,
                                   "min_ram_mb": int(a.min_ram_gb * 1024), "context": a.context}
    catalog["version"] += 1
    security.write_private(d / "catalog.json", json.dumps(security.sign_catalog(catalog, key)))
    print(f"signed catalogue version {catalog['version']}: {', '.join(catalog['models']) or 'empty'}")


def cmd_invite(a):
    reply = admin(a).call("POST", "/admin/invites", {
        "uses": a.uses, "hours": a.hours, "group": a.group,
        "pool": "reserve" if a.reserve else "laptop"})
    print(f"Run this on {'the private-cloud node' if a.reserve else 'each laptop'} "
          f"(valid {a.hours:g} h, {a.uses} use(s)):\n")
    print(f"  eacg-agent join {reply['token']}{' --dedicated' if a.reserve else ''}")


def cmd_key(a):
    c = admin(a)
    if a.action == "revoke":
        c.call("POST", "/admin/keys/revoke", {"name": a.name})
        return print("revoked")
    key = c.call("POST", "/admin/keys", {"name": a.name, "role": a.role, "quota": a.quota,
                                         "max_class": a.max_class})["key"]
    if a.role != "client":
        return print(f"{a.role} key (shown once): {key}")
    print("Give this to the user once, over a safe channel:\n\n  eacg-agent login " + security.pack(
        "login", {"url": f"https://{c.host}:{c.port}", "token": key, "pin": c.pin,
                  "networks": [str(n) for n in c.networks]}))
    print(f"\nOr use the API key directly: {key}")


def cmd_devices(a):
    o = admin(a).call("GET", "/admin/overview")
    c = o["capacity"]
    print(f"{c['usable']} usable of {c['online']} online, {c['enrolled']} enrolled; "
          f"{c['measured_tok_per_sec']} tokens/s measured{'; HALTED' if o['halted'] else ''}\n")
    for d in o["devices"]:
        h = d["hardware"]
        ram = f"{h['ram_mb'] // 1024} GB" if h.get("ram_mb") else "?"
        print(f"{d['id'][:8]}  {d['name'][:24]:24} {d['group'][:12]:12} {d['state']:11} {ram:>6}  "
              f"{h.get('backend', '?'):6} {d['tok_per_sec']:6} tok/s  "
              f"{','.join(d['models']) or '-'}  {'; '.join(d['reasons'])}")


def cmd_halt(a):
    print("halted" if admin(a).call("POST", f"/admin/{a.command}", {})["halted"] else "running")


def cmd_device(a):
    c = admin(a)
    found = [d["id"] for d in c.call("GET", "/admin/overview")["devices"] if d["id"].startswith(a.id)]
    if len(found) != 1:
        die("id must match exactly one computer")
    c.call("POST", "/admin/devices", {"action": a.action, "device_ids": found,
                                      **({"group": a.group} if a.group else {})})
    print("done")


# ---- laptop ----
def choose_engine() -> str:
    """Docker wherever it can use the hardware. Containers on a Mac cannot reach its GPU."""
    native = runtime.find_llama()
    if sensors.hardware()["backend"] == "metal" and native:
        return "native"
    if runtime.docker_ready():
        return "docker"
    if native:
        return "native"
    if platform.system() == "Darwin":
        die("no engine found. Run: brew install llama.cpp (uses the GPU), or start Docker Desktop")
    die("no engine found. Install and start Docker, or install llama.cpp")


def engine_image(cfg):
    if cfg.get("engine_image"):
        return cfg["engine_image"]
    return runtime.IMAGE_CUDA if sensors.hardware()["backend"] == "cuda" else runtime.IMAGE_CPU


def make_engine(cfg):
    kind = cfg["engine"]
    if kind == "mock":
        return runtime.MockRuntime(int(os.environ.get("EACG_MOCK_WORDS", 5)),
                                   float(os.environ.get("EACG_MOCK_DELAY", 0)))
    if kind == "docker":
        return runtime.DockerEngine(engine_image(cfg), sensors.hardware()["backend"] == "cuda", str(HOME))
    binary = runtime.find_llama()
    if not binary:
        die("llama-server not found")
    return runtime.NativeEngine(binary)


def do_join(token, engine, dedicated, image=None):
    if engine == "auto":
        engine = choose_engine()
    if engine == "docker":
        target = engine_image({"engine_image": image})
        print(f"getting the engine image: {target.split('@')[0]}", flush=True)
        if subprocess.run(["docker", "pull", "-q", target], stdout=subprocess.DEVNULL).returncode:
            die("could not get the engine image")
    make_engine({"engine": engine, "engine_image": image}).close()
    cfg = agent.join(token, HOME, dedicated, engine, image)
    print(f"This computer has joined (engine: {engine}).")
    return cfg


def cmd_join(a):
    do_join(a.token, a.engine, a.dedicated, a.engine_image)
    print("Start sharing now with: eacg-agent run")
    print("Start automatically at login with: eacg-agent autostart")
    print("Pause any time with: eacg-agent pause")


def cmd_run(a):
    path = HOME / "agent.json"
    if path.exists():
        cfg = json.loads(path.read_text())
    elif os.environ.get("EACG_JOIN_TOKEN"):  # containers: join on first start
        cfg = do_join(os.environ["EACG_JOIN_TOKEN"], os.environ.get("EACG_ENGINE", "auto"),
                      os.environ.get("EACG_DEDICATED") == "1")
    else:
        die("not joined yet; ask your admin for a join command")
    agent.Agent(cfg, HOME, make_engine(cfg)).run(lambda m: print(m, flush=True))


def cmd_status(a):
    path = HOME / "agent.json"
    print("hardware:  ", json.dumps(sensors.hardware()))
    print("right now: ", sensors.read())
    if not path.exists():
        return print("not joined to a grid")
    me = agent.Agent(json.loads(path.read_text()), HOME, runtime.MockRuntime())
    print("blocked by:", ", ".join(me.blocked()) or "nothing, ready to help")


def cmd_pause(a):
    flag = HOME / "PAUSE"
    if a.command == "pause":
        HOME.mkdir(parents=True, exist_ok=True)
        flag.touch()
    else:
        flag.unlink(missing_ok=True)
    print("paused" if a.command == "pause" else "sharing again")


def cmd_autostart(a):
    """Write a login item and print the one command that enables it."""
    frozen = getattr(sys, "frozen", False)
    cmd = [sys.executable, "run"] if frozen else [sys.executable, "-m", "eacg", "run"]
    if platform.system() == "Darwin":
        path = Path("~/Library/LaunchAgents/com.eacg.agent.plist").expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(plistlib.dumps({
            "Label": "com.eacg.agent", "ProgramArguments": cmd, "RunAtLoad": True,
            "KeepAlive": {"SuccessfulExit": False}, "ProcessType": "Background", "ExitTimeOut": 15,
            "EnvironmentVariables": {"EACG_HOME": str(HOME), "PATH": os.environ.get("PATH", "")}}))
        enable = f"launchctl bootstrap gui/{os.getuid()} {shlex.quote(str(path))}"
    elif platform.system() == "Linux":
        path = Path("~/.config/systemd/user/eacg-agent.service").expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"[Unit]\nDescription=EACG laptop agent\n\n[Service]\n"
                        f"ExecStart={shlex.join(cmd)}\nEnvironment=\"EACG_HOME={HOME}\"\n"
                        "Restart=on-failure\nMemoryMax=60%\nCPUWeight=1\nTimeoutStopSec=15\n\n"
                        "[Install]\nWantedBy=default.target\n")
        enable = "systemctl --user enable --now eacg-agent"
    else:
        return print("Run once to enable:\n  schtasks /Create /SC ONLOGON /TN EACG /TR "
                     f"\"{subprocess.list2cmdline(cmd)}\"")
    print(f"wrote {path}\nRun once to enable:\n  {enable}")


# ---- people who submit work ----
def cmd_login(a):
    HOME.mkdir(parents=True, exist_ok=True)
    security.write_private(HOME / "client.json", json.dumps(security.unpack("login", a.token)))
    models = [m["id"] for m in user().call("GET", "/v1/models")["data"]]
    print(f"logged in; models: {', '.join(models) or 'none yet'}")


def submit(a, body):
    c = user()
    if not a.model:
        models = [m["id"] for m in c.call("GET", "/v1/models")["data"]]
        if len(models) != 1:
            die(f"choose --model from: {', '.join(models) or 'none available'}")
        a.model = models[0]
    c.close()  # fresh connection: a submission must never be retried silently
    return c.call("POST", "/v1/jobs", {"model": a.model, "deadline_hours": a.deadline_hours, **body},
                  timeout=120, headers={"X-Data-Classification": a.classification})["id"]


def cmd_ask(a):
    print("job", submit(a, {"messages": [{"role": "user", "content": a.prompt}]}))


def cmd_batch(a):
    items = [json.loads(line) for line in Path(a.file).read_text().splitlines() if line.strip()]
    print("job", submit(a, {"items": items, "max_tokens": a.max_tokens, "name": Path(a.file).name}))


def cmd_code(a):
    items, max_tokens, manifest = coding.build(a.instruction, a.files)
    job = submit(a, {"items": items, "max_tokens": max_tokens, "temperature": 0, "name": "code"})
    folder = HOME / "jobs"
    folder.mkdir(parents=True, exist_ok=True)
    security.write_private(folder / f"{job}.json", json.dumps(manifest))
    print(f"job {job}\nWhen it is done: eacg-agent fetch {job} --out changes.patch")


def cmd_jobs(a):
    for j in user().call("GET", "/v1/jobs")["data"]:
        counts = ", ".join(f"{v} {k}" for k, v in sorted(j["items"].items()))
        print(f"{j['id']}  {j['status']:11}  {j['name'][:20]:20}  {counts}")


def cmd_cancel(a):
    user().call("DELETE", f"/v1/jobs/{a.job}")
    print("cancelled and deleted")


def cmd_fetch(a):
    c = user()
    while c.call("GET", f"/v1/jobs/{a.job}")["status"] != "finished":
        if not a.wait:
            die("job is still running; add --wait to block until it finishes")
        time.sleep(2)
    results = c.call("GET", f"/v1/jobs/{a.job}/results")["data"]
    manifest = HOME / "jobs" / f"{a.job}.json"
    problems = []
    if manifest.exists():
        text, problems = coding.patch(json.loads(manifest.read_text()), results)
    else:
        text = "".join(json.dumps(r) + "\n" for r in results)
    if a.out:
        Path(a.out).write_text(text)
        print(f"wrote {a.out}" + ("; review it, then: git apply " + a.out if manifest.exists() else ""))
    else:
        print(text, end="")
    for p in problems:
        print("skipped", p, file=sys.stderr)
    if problems or any(r["status"] != "completed" for r in results):
        raise SystemExit(1)


def main(argv=None, app=None):
    """app limits the commands to one of the two apps; None offers both."""
    p = argparse.ArgumentParser(prog=f"eacg-{app}" if app else "eacg", description={
        "center": "EACG Command Center: manage computers, models, rules and access.",
        "agent": "EACG Endpoint app: share this computer's idle time, and submit jobs."}.get(app))
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND")
    env = os.environ.get

    def center(name, fn, text):
        s = argparse.ArgumentParser() if app == "agent" else sub.add_parser(name, help=text)
        s.set_defaults(fn=fn)
        s.add_argument("--dir", default=env("EACG_SERVER_DIR", str(Path.home() / ".eacg-server")),
                       help="Command Center data directory")
        return s

    def endpoint(name, fn, text):
        s = argparse.ArgumentParser() if app == "center" else sub.add_parser(name, help=text)
        s.set_defaults(fn=fn)
        return s

    s = center("serve", cmd_server, "set up on first run, then start")
    s.add_argument("--vpn", action="append", default=[env("EACG_VPN")] if env("EACG_VPN") else None,
                   help="private network computers connect from (repeatable)")
    s.add_argument("--host", default=env("EACG_HOST"),
                   help="this server's address inside the VPN (default: detected)")
    s.add_argument("--listen", default=env("EACG_LISTEN"), help="address to bind (default: --host)")
    s.add_argument("--port", type=int, default=int(env("EACG_PORT", "8443")))
    s.add_argument("--tls-cert", help="company certificate (default: self-signed and pinned)")
    s.add_argument("--tls-key")
    center("admin-key", cmd_admin_key, "print the key for signing in to the console")
    center("health", cmd_health, "check that the server answers")
    s = center("model", cmd_model, "approve or withdraw a model")
    s.add_argument("action", choices=["add", "remove"])
    s.add_argument("target", help="GGUF file to add, or model name to remove")
    s.add_argument("--name")
    s.add_argument("--min-ram-gb", type=float, default=6)
    s.add_argument("--context", type=int, default=4096)
    s.add_argument("--publisher-key", help="signing key, if you keep it off the server")
    s = center("invite", cmd_invite, "create the join command for computers")
    s.add_argument("--uses", type=int, default=1, help="how many computers may use it")
    s.add_argument("--hours", type=float, default=24)
    s.add_argument("--group", default="default")
    s.add_argument("--reserve", action="store_true", help="for an always-on private-cloud node")
    s = center("key", cmd_key, "create or revoke an access key")
    s.add_argument("action", choices=["create", "revoke"])
    s.add_argument("name")
    s.add_argument("--role", choices=["client", "viewer", "admin"], default="client")
    s.add_argument("--max-class", choices=server.CLASSES, default="internal")
    s.add_argument("--quota", type=int, default=2_000_000, help="tokens per day")
    center("devices", cmd_devices, "list all computers")
    s = center("device", cmd_device, "act on one computer")
    s.add_argument("action", choices=["pause", "resume", "quarantine", "release", "move", "remove"])
    s.add_argument("id")
    s.add_argument("--group", help="for move")
    center("halt", cmd_halt, "stop all work now")
    center("resume", cmd_halt, "continue after a halt")

    s = endpoint("join", cmd_join, "connect this computer to a Command Center")
    s.add_argument("token")
    s.add_argument("--engine", choices=["auto", "docker", "native", "mock"], default="auto")
    s.add_argument("--engine-image", help="your own copy of the engine image")
    s.add_argument("--dedicated", action="store_true", help="always-on node, no employee")
    endpoint("run", cmd_run, "share idle compute")
    endpoint("status", cmd_status, "why this computer can or cannot help right now")
    endpoint("pause", cmd_pause, "stop sharing")
    endpoint("unpause", cmd_pause, "share again")
    endpoint("autostart", cmd_autostart, "start at login")
    endpoint("login", cmd_login, "save your key for submitting jobs").add_argument("token")
    ask = endpoint("ask", cmd_ask, "submit one prompt as a background job")
    ask.add_argument("prompt")
    batch = endpoint("batch", cmd_batch, "submit a JSONL file, one {\"messages\": [...]} per line")
    batch.add_argument("file")
    batch.add_argument("--max-tokens", type=int, default=512)
    code = endpoint("code", cmd_code, "submit a coding task over files")
    code.add_argument("instruction")
    code.add_argument("files", nargs="+")
    for s in (ask, batch, code):
        s.add_argument("--model")
        s.add_argument("--deadline-hours", type=float, default=24)
        s.add_argument("--classification", choices=server.CLASSES, default="internal")
    endpoint("jobs", cmd_jobs, "list your jobs")
    s = endpoint("fetch", cmd_fetch, "get results, or a patch for coding jobs")
    s.add_argument("job")
    s.add_argument("--out")
    s.add_argument("--wait", action="store_true")
    endpoint("cancel", cmd_cancel, "cancel and delete a job").add_argument("job")

    a = p.parse_args(argv)
    try:
        a.fn(a)
    except (ApiError, ValueError, OSError) as e:
        die(e)


def center_main():
    main(app="center")


def agent_main():
    main(app="agent")
