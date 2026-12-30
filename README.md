# Enterprise AI Compute Grid (EACG)

Run open-source LLM jobs on idle company laptops, inside your VPN, with the employee always
taking priority.

> **Prototype v0.3.** Tested with simulated models only, and not security-reviewed. The Docker files
> have not been run yet. Read the [known gaps](docs/safety.md#known-gaps) before a pilot. Savings are
> not guaranteed either: see the [cost analysis](docs/research.md#economics).

## Two apps

| | Command Center (`eacg-center`) | Endpoint app (`eacg-agent`) |
| --- | --- | --- |
| Runs on | One server in your VPN or private cloud | Every laptop that shares compute |
| Used by | Admins, in a browser | Runs in the background; the employee can pause it |
| Does | Shows and manages all computers, groups, rules, models, access, jobs and the audit log | Watches activity, power and VPN; runs the model when the laptop is idle |
| Docker | Runs in a container | Small native program that runs the model in a container |

```
 admin browser ----+
                   v
 apps, users --> Command Center (Docker) <--HTTPS, outbound only-- Endpoint app --> model container
                                         <------------------------ always-on node (Docker, optional)
```

The Endpoint app itself is native because a container cannot see whether someone is typing, on
battery or in a call. On Macs the model also runs natively: Docker containers there cannot use the
GPU. See [how it works](docs/architecture.md#docker).

Each job item runs whole on one computer. If that computer goes away, another continues from the
last checkpoint.

## Try it

With Docker, on one computer, using pretend laptops:

```sh
sh scripts/docker-trial.sh        # prints the console address and key
sh scripts/docker-trial.sh down   # removes everything
```

Without Docker (about a minute; kills a pretend laptop mid-answer and shows another finishing):

```sh
python3 -m venv .venv && . .venv/bin/activate && pip install -e .
sh scripts/demo.sh
```

## Set up a real grid

**1. Command Center**, on a Linux server inside the VPN, with GGUF files in `./models`:

```sh
export EACG_VPN=10.8.0.0/16 EACG_HOST=10.8.0.1
docker compose up -d --build
docker compose exec center eacg-center admin-key      # sign in at https://10.8.0.1:8443
docker compose exec center eacg-center model add /import/company-small.gguf --name small --min-ram-gb 6
```

**2. Endpoint app.** Build the installer once per operating system with `sh scripts/build-agent.sh`.
It gives one file, `dist/eacg-agent`, that needs no Python. Sign it and distribute it through your
device management tool.

**3. Connect laptops.** In the console choose **Computers, Add computers**, then run the command it
shows on each laptop:

```sh
eacg-agent join eacg-join.XXXX
eacg-agent run                    # or `eacg-agent autostart` to start at login
```

The laptop picks its engine: Docker on Windows and Linux; on Macs, native llama.cpp
(`brew install llama.cpp`) so the GPU is used. Override with `--engine docker`. It then
downloads the largest approved models that fit.

**4. Optional but recommended: an always-on node.** It takes work laptops did not pick up, and is the
only place `restricted` data may run. Create an invite of that type in the console, then:

```sh
EACG_JOIN_TOKEN=eacg-join.XXXX docker compose -f compose.node.yaml up -d --build
```

## Submit work

Create a key with `eacg-center key create my-team`, then on any computer with the Endpoint app:

```sh
eacg-agent login eacg-login.XXXX
eacg-agent code "Add type hints" src/a.py src/b.py   # one item per file, runs in parallel
eacg-agent fetch JOB --wait --out changes.patch      # review it, then: git apply changes.patch
eacg-agent batch prompts.jsonl                       # one {"messages": [...]} per line
eacg-agent jobs
```

Coding jobs only produce text. Nothing is executed or applied for you: review and test each patch.

Apps can call `POST /v1/jobs` (up to 1,000 items) or, for short interactive requests, the
OpenAI-style `POST /v1/chat/completions` (no streaming).

## Stay in control

Everything here is in the console; the command line does the same.

| Action | Effect |
| --- | --- |
| Halt / resume all work | Stops every computer within seconds; queued jobs are kept |
| Pause / resume computers | They finish nothing more until resumed; their work moves elsewhere |
| Quarantine / release / remove | Lock out, let back in, or delete a computer |
| Groups & rules | Idle time, processor share, free memory and allowed hours per group |
| `eacg-center model remove NAME` | Withdraws a model from every laptop |
| Access | Create and revoke client, viewer and admin keys |
| `GET /metrics` | Prometheus metrics (viewer key) |

On the laptop, `eacg-agent status` explains why it is or is not helping, and `eacg-agent pause` stops it.

## More

- [How it works](docs/architecture.md): fallback, data transfer, latency
- [Safety and known gaps](docs/safety.md)
- [Research and costs](docs/research.md)

```sh
python -m unittest discover -s tests -t .   # tests
python scripts/loadtest.py                  # server overhead with 300 simulated laptops
python scripts/cost.py --laptops 500        # your own economics
```

## Roadmap

| Step | Goal |
| --- | --- |
| Next | Real model and real Docker on macOS, Windows and Linux: speed, stop time, answer quality |
| Then | 20 to 50 laptop pilot on non-sensitive data, then decide using measured cost |
| After | SSO, device certificates, signed installers, a tray icon, PostgreSQL and a standby server |

Not planned: splitting one model across laptops, or running arbitrary code on them.

## Licence

[Apache 2.0](LICENSE)
