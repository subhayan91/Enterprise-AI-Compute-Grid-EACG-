# Safety and control

**Status: prototype, not security-reviewed. Do not use real sensitive data yet.**

## How data stays inside

| Layer | Control |
| --- | --- |
| Network | The server accepts only private address ranges you list, and drops others before reading anything. Public ranges are refused at setup |
| VPN | The laptop checks that its real route to the server uses a VPN address, before each task and every second during one. Off the VPN, it stops and makes no contact |
| Server identity | The laptop checks the server's exact certificate, so a look-alike on a home or hotel network fails |
| No detours | Proxy settings are ignored and redirects are not followed |
| Model process | In Docker: no network at all, read-only, no privileges, fixed limits. Native on macOS: a sandbox blocks outside network access and writes to the home folder |
| Stored data | Prompts, checkpoints and results are encrypted on the server and never written to disk by the laptop agent. Logs contain no text |
| Classification | `restricted` data runs only on private-cloud nodes enrolled by an admin |

**The firewall is the real boundary.** Address checks support it but do not replace it. Place the
server where only the VPN can reach it, and block its outbound internet access. If home networks
use the same address range as your VPN, the laptop's address check alone cannot tell them apart;
the certificate check still protects the connection.

Set `EACG_DATA_KEY` from your secret manager to keep the encryption key off the server's disk
(then delete `data.key`).

## How laptops and people are protected

- Work stops when the employee returns, unplugs, starts a call, or runs `eacg-agent pause`.
- If power, activity, memory or temperature cannot be read, nothing runs.
- Minimum rules live on the laptop. The Command Center can only make them stricter.
- Tasks are text only. Laptops never execute code from a job.
- Models must be in a signed catalogue and match their checksum. Older catalogues are rejected.
- Keep `publisher.key` off the server (`eacg-center model add --publisher-key PATH`). While it stays there,
  someone who takes over the server can approve a malicious model.

## Admin controls

Halt, pause, quarantine, removal, group rules, model withdrawal, key revocation, daily quotas, separate admin, viewer and client
keys, and an audit log that reveals edited entries. A laptop that cannot reach the server stops
within about 30 seconds, so a halt cannot be avoided by going offline.

## Known gaps

1. **A laptop owner with admin rights can read prompts in memory.** Software cannot fully prevent
   this. Send only what any enrolled employee may see.
2. **A tampered laptop can return false answers.** Results are not verified, so review patches.
3. **No real model has been run yet.** Tests use a mock and stand-ins for `llama-server`
   and `docker`. The Dockerfiles and compose files have never been built or started.
4. **Windows and Linux agents are untested**, and a native (non-Docker) engine there has no sandbox. Windows
   cannot report temperature, so it stays blocked unless `require_thermal_reading` is false. Linux
   activity detection needs X11 and `xprintidle`.
5. **Limits differ by engine.** Docker enforces processor and memory limits. The native engine limits
   processor threads but not memory or GPU use.
6. **Call detection** relies on the app keeping the screen awake (macOS) or being full screen
   (Windows). Audio-only calls may be missed.
7. **Data class is declared by the sender.** Nothing scans the content.
8. **Device tokens are files**, not hardware-bound certificates. No SSO; keys are shared secrets.
9. **Audit entries cut from the end are not detected.** Ship the log to other storage.
10. **The installer is unsigned**, and there are no automatic updates or standby server.
11. **Docker access is powerful.** On Linux, a user allowed to run Docker effectively has admin rights on
    that laptop. Prefer rootless Docker or Docker Desktop.
12. **`eacg-center admin-key` prints a full-control key.** Limit who can log in to that server, and give
    people their own viewer or admin keys.

## People

Tell employees what runs, when, and what is reported (hardware, idle or busy, reasons). Check
works-council, labour and privacy duties first. Decide who pays for power and wear at home.
