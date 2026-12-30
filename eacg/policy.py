"""The local policy gate. It lives on the laptop: the coordinator cannot loosen it."""

import time
from dataclasses import dataclass, replace
from pathlib import Path

from .sensors import Snapshot


@dataclass
class Policy:
    min_idle_seconds: float = 300
    require_ac_power: bool = True
    min_free_ram_mb: int = 4096
    require_thermal_reading: bool = True
    max_cpu_load: float = 0.5
    dedicated: bool = False  # private-cloud node with no employee on it
    pause_file: str = "~/.eacg/PAUSE"
    cpu_percent: float = 50  # share of processor cores the model may use
    hours: tuple = None      # (22, 6) means only between 22:00 and 06:00 local time

    def tightened(self, rules: dict) -> "Policy":
        """Apply Command Center rules, but only where they are stricter than ours."""
        new = {}
        for name, pick in (("min_idle_seconds", max), ("min_free_ram_mb", max),
                           ("max_cpu_load", min), ("cpu_percent", min)):
            if isinstance(rules.get(name), (int, float)):
                new[name] = pick(getattr(self, name), rules[name])
        if rules.get("hours") and not self.hours:
            new["hours"] = tuple(rules["hours"])
        return replace(self, **new)

    def violations(self, s: Snapshot, running: bool = False, own_load: bool = False) -> list:
        """Reasons this laptop must not run inference now. Empty means allowed.

        While a task runs, the model itself occupies memory, so the free-memory
        floor drops to a quarter. own_load means recent CPU load may be our own.
        """
        out = []
        if Path(self.pause_file).expanduser().exists():
            out.append("paused by employee")
        if self.hours:
            start, end = self.hours
            hour = time.localtime().tm_hour
            if not (start <= hour < end if start < end else hour >= start or hour < end):
                out.append("outside allowed hours")
        if self.dedicated:
            return out
        if self.require_ac_power and s.on_ac_power is not True:
            out.append("not on AC power")
        if s.idle_seconds is None:
            out.append("cannot tell whether the user is active")
        elif s.idle_seconds < (
                min(30, self.min_idle_seconds) if running else self.min_idle_seconds):
            # a task only starts after a long idle spell, so while one runs any
            # input in the last 30 s is new and means "stop"
            out.append("user active")
        if s.display_held:
            out.append("call, presentation or video in progress")
        if not running and not own_load and s.cpu_load is not None \
                and s.cpu_load > self.max_cpu_load:
            out.append("computer is busy")
        floor = self.min_free_ram_mb // 4 if running else self.min_free_ram_mb
        if s.free_ram_mb is None or s.free_ram_mb < floor:
            out.append("low memory")
        if s.thermal_ok is False or (s.thermal_ok is None and self.require_thermal_reading):
            out.append("thermal state not OK")
        return out
