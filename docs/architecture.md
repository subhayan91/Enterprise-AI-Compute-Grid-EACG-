# How it works

## Life of a job

1. A user submits a job. The server checks the key, data class, quota and model, then stores each
   item encrypted in its database.
2. Idle laptops hold an open request to the server ("long poll"). One receives the item at once.
3. The laptop runs it with a local `llama-server` and sends a checkpoint about every 3 seconds.
4. The result is stored encrypted, and the prompt and checkpoint are erased.
5. The user fetches the result. It is deleted after 24 hours, or earlier with `eacg-agent cancel`.

Laptops ask for work, so they need no open ports and the server never guesses who is free.

## Docker

| Part | Where it runs | Why |
| --- | --- | --- |
| Command Center | Container: non-root, read-only, no extra privileges | Easy to install and update |
| Always-on node | Container with the Endpoint app and engine together | No employee to protect |
| Endpoint app on a laptop | Native program | Must see typing, power, calls and the real VPN route, which a container cannot |
| Model on Windows or Linux laptops | Container (NVIDIA GPUs supported) | Strong isolation and hard limits |
| Model on Macs | Native process in a macOS sandbox | Containers on a Mac cannot reach its GPU; `--engine docker` works but uses the processor only |

The model container has **no network at all**. The Endpoint app talks to it through `docker exec`,
so no port is opened and the model has no way to send data out. It is also read-only, runs as a normal
user, and has fixed processor and memory limits. Stopping work deletes the container, which frees its
memory. Leftovers from a crash are removed at the next start.

The engine image is pinned to an exact version. To avoid downloads from the internet, copy it to your
own registry and join with `--engine-image`.

The Command Center uses host networking because the VPN check needs each caller's real address. Docker
Desktop may hide it, so run production on Linux. The trial setup uses a private Docker network instead.

## Central rules

Admins set rules per group. A laptop applies a rule only if it is stricter than its own setting, and
some protections cannot be changed centrally at all: mains power, no active user, no call in progress.
So even a taken-over Command Center cannot make a laptop work while someone uses it. Rules arrive with
the next check-in, about 20 seconds, and always before a task starts.

## When a computer goes away

| Event | What happens | Delay before another computer can take it |
| --- | --- | --- |
| Employee returns, unplugs, or starts a call; admin pauses it | Agent stops, sends its text so far | About a second plus one request |
| Normal shutdown or logout | Same, on the shutdown signal | Same |
| Power loss, crash, lid closed, VPN drop | Server hears nothing and the lease runs out | 30 s (`lease_seconds`) |
| Laptop wakes up later with an old answer | Rejected: each assignment has a number, and only the newest counts | None |
| Short network outage | Laptop keeps working and retries | None if under 30 s |
| Main server restarts | Jobs are on disk; running laptops reconnect and deliver | Restart time |
| Item fails 3 times, or silences 5 laptops | Marked failed, so one bad item cannot take down the fleet | - |
| No laptop is free | Item waits; the fallback node takes it after 15 min (3 s if interactive) | As configured |
| Nothing finishes before the deadline | Marked failed with a reason (default 24 h) | - |

**Resuming.** The next computer receives the prompt plus the text written so far and continues
from there. It must re-read that text first, and up to about 3 seconds of work is lost. Results
can differ slightly from an uninterrupted run.

Settings live in `server.json` in the server directory. Restart the server after editing.

## Finding and using compute

On joining, a laptop reports OS, processor, memory and GPU type. It then picks the largest approved
models needing at most 60% of its memory (two by default). Real speed is measured from
completed work, not guessed from the hardware.

- Background items go to any eligible laptop, highest priority first, then oldest.
- Interactive requests go to the fastest laptop that is waiting.
- Work is accepted only when the laptop is on the VPN, on mains power, idle for 5 minutes, cool,
  not in a call or presentation, not busy, and has free memory.

## Data transfer and latency

| Topic | Approach |
| --- | --- |
| Prompts and answers | Small text over one reused TLS 1.3 connection; no reconnect per item |
| Model files | Downloaded once, throttled to 20 MB/s, resumable, at most 10 chunks served at a time |
| Waiting for work | Long poll, so an item leaves the server as soon as a laptop is free |
| Slow or distant laptops | Measured network time is shown per laptop |

Measured on one Apple M4 machine, with server and 300 simulated laptops over loopback and **no
inference**: about 10 ms typical request overhead (13 ms at p95), and about 1,000 items per second. Your
VPN round trip adds to this.

In practice, generation time dominates. At 20 tokens/s, a 500-token answer takes 25 s; a 40 ms VPN
round trip barely matters. That is why each item runs on one laptop: splitting a model across
laptops would pay the network delay for every token.

**Several sites:** run one server per region or private cloud and keep each site's data there.
Servers do not share jobs.

## Limits of this version

- One server process with SQLite. Jobs survive a restart, but there is no standby server. Back up
  the server directory, including `data.key`; without it, stored jobs cannot be read.
- The Endpoint app has no window or tray icon yet, only commands.
- A first model load can take a while, and is repeated after the employee has used the laptop.
- One file per coding item, with limited length. No multi-file reasoning.
