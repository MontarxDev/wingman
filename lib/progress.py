"""Live install progress for the wizard and the terminal.

Clean log lines go to the log file. Download bars, speeds, and the heartbeat
stay on the status line and in the progress snapshot. They are not appended
to the log.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_PAIR = re.compile(
    r"(\d+(?:\.\d+)?)\s*(B|KB|MB|GB|KiB|MiB|GiB)\s*/\s*(\d+(?:\.\d+)?)\s*(B|KB|MB|GB|KiB|MiB|GiB)",
    re.IGNORECASE,
)
_SPEED = re.compile(r"(\d+(?:\.\d+)?)\s*(B|KB|MB|GB|KiB|MiB|GiB)/s", re.IGNORECASE)
_PERCENT = re.compile(r"(\d+(?:\.\d+)?)\s*%")
_CLOCK = re.compile(r"(?:(\d+)h)?(\d+)m(\d+)s")


@dataclass(frozen=True)
class Step:
    id: str
    name: str
    usual_minutes: int


# A stalled model pull can report a multi-day ETA (2617h). That number is not
# useful, so the status line and the wizard leave it out.
MAX_SHOWN_ETA_SECONDS = 24 * 3600


def shown_eta(seconds: float | None) -> float | None:
    if seconds is None:
        return None
    value = float(seconds)
    if value <= 0 or value >= MAX_SHOWN_ETA_SECONDS:
        return None
    return value


def format_duration(seconds: float | None) -> str:
    if seconds is None:
        return "unknown"
    total = max(0, int(round(seconds)))
    hours, rest = divmod(total, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def _mb(value: str, unit: str) -> float:
    number = float(value)
    key = unit.lower()
    if key == "b":
        return number / 1024 / 1024
    if key in {"kb", "kib"}:
        return number / 1024
    if key in {"gb", "gib"}:
        return number * 1024
    return number


def parse_transfer(line: str) -> dict | None:
    """Read one docker or ollama progress line. Ordinary log lines return None."""
    visible = _ANSI.sub("", line or "").replace("\r", "").strip()
    if not visible:
        return None
    if visible.startswith("{") and ("progressDetail" in visible or '"status"' in visible):
        try:
            payload = json.loads(visible)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict):
            detail = payload.get("progressDetail") or {}
            current = detail.get("current")
            total = detail.get("total")
            if current is None or not total:
                return {"ignore": True}
            label = str(payload.get("id") or payload.get("status") or "Download")
            return {
                "id": label,
                "label": "Download",
                "done_mb": float(current) / 1024 / 1024,
                "total_mb": float(total) / 1024 / 1024,
                "speed_mb_s": None,
                "eta_seconds": None,
                "percent": None,
            }
    pair = _PAIR.search(visible)
    speed = None
    speed_match = _SPEED.search(visible)
    if speed_match:
        speed = _mb(speed_match.group(1), speed_match.group(2))
    percent = None
    percent_match = _PERCENT.search(visible)
    if percent_match:
        percent = float(percent_match.group(1))
    eta = None
    clock = _CLOCK.search(visible)
    if clock and (clock.group(1) or clock.group(2)):
        eta = int(clock.group(1) or 0) * 3600 + int(clock.group(2) or 0) * 60 + int(clock.group(3) or 0)
    if pair:
        kind = "Model" if "pull" in visible.lower() else "Download"
        return {
            "id": kind,
            "label": kind,
            "done_mb": _mb(pair.group(1), pair.group(2)),
            "total_mb": _mb(pair.group(3), pair.group(4)),
            "speed_mb_s": speed,
            "eta_seconds": eta,
            "percent": percent,
        }
    if percent is not None and (speed is not None or "pull" in visible.lower() or "download" in visible.lower()):
        return {
            "id": "Download",
            "label": "Model" if "pull" in visible.lower() else "Download",
            "done_mb": None,
            "total_mb": None,
            "speed_mb_s": speed,
            "eta_seconds": eta,
            "percent": percent,
        }
    return None


def _secret(text: str) -> bool:
    low = text.lower()
    return any(word in low for word in ("password=", "client_secret", "secret_key", "token="))


def plain_why(exc: BaseException, step_name: str) -> str:
    raw = str(exc).strip()
    window = "needs the updates window: run wingman network window open"
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped == window or (stripped.startswith("Wingman needs the ") and "Run: sudo apt install " in stripped):
            return stripped
    needed = "Wingman needs the ipset and iptables packages. Run: sudo apt install ipset iptables"
    if needed in raw:
        return needed
    text = " ".join(raw.split())
    if getattr(exc, "choice", "") in {"volumes", "docker"} and text:
        return text
    if _secret(raw):
        return "A required command stopped. The detail was withheld because it looked like a secret."
    lines = [line.strip() for line in raw.splitlines() if line.strip()]
    if lines and lines[0].lower().startswith("command failed"):
        extra = lines[1:]
        if extra:
            shown = "\n".join(extra[-12:])
            if len(shown) > 900:
                shown = shown[-900:]
            return shown
        return f"A required command stopped during {step_name.lower()}."
    low = text.lower()
    if "skillspector download failed" in low:
        return raw if len(raw) <= 500 else raw[:500]
    if isinstance(exc, TimeoutError) or "timed out" in low:
        return f"{step_name} ran longer than expected and was stopped."
    if "no space" in low:
        return "The disk filled up, so this step stopped."
    if "permission denied" in low or "operation not permitted" in low:
        return f"{step_name} was blocked by a permission check."
    if any(word in low for word in ("connection", "network is unreachable", "name or service not known", "temporary failure", "could not reach")):
        return f"{step_name} could not reach the server it needs."
    if "command failed" in low:
        return f"A required command stopped during {step_name.lower()}."
    if text and len(text) <= 280:
        return text[0].upper() + text[1:] if text[0].islower() else text
    return f"{step_name} did not finish."


def retry_command(*, answers_saved: bool, pull_only: bool) -> str:
    if not answers_saved:
        return "sudo wingman install"
    flag = " --pull-only" if pull_only else ""
    return f"sudo wingman install --config /etc/wingman/answers.json{flag}"


def failure_text(step: int, total: int, name: str, why: str, retry: str) -> str:
    return f"Step {step} of {total} failed: {name}.\nWhy: {why}\nRetry: {retry}"


class InstallLog:
    """Callable log. Progress lines update the snapshot and are not stored."""

    def __init__(
        self,
        steps: list[Step] | None = None,
        *,
        path: Path | None = None,
        echo=None,
        tty=None,
        interval: float = 2.0,
        clock=time.monotonic,
    ):
        self.steps = list(steps or [])
        self.path = path
        self.echo = echo
        self.tty = tty
        self.interval = interval
        self.clock = clock
        self.lines: list[str] = []
        self.index = 0
        self.started = clock()
        self.step_started = self.started
        self.parts: dict[str, dict] = {}
        self.download: dict | None = None
        self.failure: dict | None = None
        self.answers_saved = False
        self.pull_only = False
        self.on_change = None
        self._speed = None
        self._prev_done = None
        self._prev_at = None
        self._beats = 0
        self._percent_floor = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="wingman-progress", daemon=True)
        self._thread.start()
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)

    def close(self) -> None:
        self._stop.set()
        if self.tty is not None:
            self.tty.write("\n")
            self.tty.flush()

    def set_steps(self, steps: list[Step]) -> None:
        with self._lock:
            self.steps = list(steps)
            self.index = 0
            self.step_started = self.clock()
        self._emit()

    def begin(self, step_id: str) -> None:
        with self._lock:
            found = next((i for i, step in enumerate(self.steps) if step.id == step_id), None)
            if found is None:
                self.steps.append(Step(step_id, step_id, 1))
                found = len(self.steps) - 1
            self.index = found
            self.step_started = self.clock()
            self.parts = {}
            self.download = None
            self._speed = None
            self._prev_done = None
            self._prev_at = None
            name = self.steps[found].name
            total = len(self.steps)
            number = found + 1
        self(f"Step {number} of {total}: {name}.")
        self._emit()

    def feed(self, line: str) -> None:
        for part in str(line).split("\r"):
            self._feed_one(part)

    def _feed_one(self, line: str) -> None:
        from lib.setup import hide_progress_line

        parsed = parse_transfer(line)
        if parsed:
            if not parsed.get("ignore"):
                self._note_download(parsed)
            return
        if hide_progress_line(line):
            return
        stripped = _ANSI.sub("", line).replace("\r", "").strip()
        if not stripped:
            return
        if stripped.startswith("{") and "status" in stripped:
            return
        self(stripped)

    def __call__(self, line: str) -> None:
        text = str(line).rstrip()
        if not text:
            return
        with self._lock:
            self.lines.append(text)
            self.lines = self.lines[-400:]
            self._write_line(text)
        if self.tty is not None:
            self.tty.write("\r\x1b[K" + text + "\n")
            self.tty.flush()
        if self.echo is not None:
            self.echo(text)
        self._emit()

    def fail(self, exc: BaseException) -> dict:
        with self._lock:
            total = max(1, len(self.steps))
            index = min(self.index, total - 1)
            step = self.steps[index] if self.steps else Step("install", "Install", 1)
            number = index + 1
            name = step.name
            saved = self.answers_saved
            pull_only = self.pull_only
        why = plain_why(exc, name)
        retry = retry_command(answers_saved=saved, pull_only=pull_only)
        text = failure_text(number, total, name, why, retry)
        info = {
            "step": number,
            "steps": total,
            "step_name": name,
            "why": why,
            "retry": retry,
            "text": text,
        }
        choice = getattr(exc, "choice", "") or ""
        if choice:
            info["choice"] = choice
        volumes = getattr(exc, "volumes", None)
        if volumes:
            info["volumes"] = list(volumes)
        with self._lock:
            self.failure = info
        self._stop.set()
        return info

    def write_failure(self) -> None:
        info = self.failure
        if not info:
            return
        for line in info["text"].splitlines():
            self(line)
        if self.tty is not None:
            self.tty.write("\n" + info["text"] + "\n")
            self.tty.flush()

    def snapshot(self) -> dict:
        now = self.clock()
        with self._lock:
            total = max(1, len(self.steps))
            index = min(self.index, max(0, total - 1))
            step = self.steps[index] if self.steps else Step("install", "Starting", 1)
            weights = [max(1, item.usual_minutes) for item in self.steps] or [1]
            weight_sum = sum(weights)
            done_weight = sum(weights[:index])
            usual = max(1, step.usual_minutes)
            elapsed = max(0.0, now - self.started)
            step_elapsed = max(0.0, now - self.step_started)
            download = dict(self.download) if self.download else None
            if download is not None:
                download["eta_seconds"] = shown_eta(download.get("eta_seconds"))
            usual_seconds = usual * 60
            if step_elapsed <= usual_seconds:
                fraction = step_elapsed / usual_seconds
            else:
                # Keep moving after the usual time instead of freezing near 90%.
                fraction = 1 - (0.15 * usual_seconds / (usual_seconds + (step_elapsed - usual_seconds)))
            if download and download.get("percent") is not None:
                fraction = max(fraction, min(0.99, float(download["percent"]) / 100))
            fraction = min(0.99, max(0.0, fraction))
            percent = int(round(100 * (done_weight + weights[index] * fraction) / weight_sum))
            percent = max(0, min(99, percent))
            # A new layer reporting 0% must not pull the bar backwards.
            percent = max(self._percent_floor, percent)
            self._percent_floor = percent
            planned = 0.0
            for position, item in enumerate(self.steps or [step]):
                if position < index:
                    continue
                planned += item.usual_minutes * 60
            # Count down with the clock. A download line that reports ETA 0 used to
            # pin this at the sum of the later steps (34 minutes on the image and
            # model steps) for the whole step.
            remaining = max(0.0, planned - step_elapsed)
            if not self.steps:
                remaining = 0.0
            note = f"Still working, this step usually takes ~{usual} min."
            return {
                "step": index + 1 if self.steps else 0,
                "steps": len(self.steps),
                "step_id": step.id,
                "step_name": step.name if self.steps else "Starting",
                "percent": percent,
                "elapsed_seconds": round(elapsed, 1),
                "step_elapsed_seconds": round(step_elapsed, 1),
                "usual_minutes": usual,
                "remaining_seconds": round(remaining, 1),
                "note": note,
                "download": download,
                "lines": list(self.lines),
                "beats": self._beats,
                "failure": dict(self.failure) if self.failure else None,
            }

    def status_line(self) -> str:
        snap = self.snapshot()
        width = 20
        filled = int(round(width * snap["percent"] / 100))
        bar = "#" * filled + "-" * (width - filled)
        download = snap.get("download") or {}
        detail = ""
        if download:
            if download.get("total_mb"):
                detail = (
                    f" | {download.get('label') or 'Download'} "
                    f"{download.get('done_mb') or 0:.0f}/{download['total_mb']:.0f} MB"
                )
            elif download.get("percent") is not None:
                detail = f" | {download.get('label') or 'Download'} {download['percent']:.0f}%"
            if download.get("speed_mb_s"):
                detail += f" {download['speed_mb_s']:.1f} MB/s"
            if download.get("eta_seconds"):
                detail += f" ETA {format_duration(download['eta_seconds'])}"
        return (
            f"Step {snap['step']} of {snap['steps']}: {snap['step_name']} "
            f"[{bar}] {snap['percent']}% "
            f"elapsed {format_duration(snap['elapsed_seconds'])} "
            f"left {format_duration(snap['remaining_seconds'])}"
            f"{detail} "
            f"| {snap['note']}"
        )

    def _note_download(self, item: dict) -> None:
        now = self.clock()
        with self._lock:
            self.parts[str(item.get("id") or item.get("label") or "download")] = item
            known = [part for part in self.parts.values() if part.get("total_mb")]
            reported_etas: list = []
            if known:
                done = sum(float(part.get("done_mb") or 0) for part in known)
                total = sum(float(part["total_mb"]) for part in known)
                label = known[-1].get("label") or "Download"
                percent = (done / total * 100) if total else 0
                reported_speeds = [part.get("speed_mb_s") for part in known if part.get("speed_mb_s")]
                reported = reported_speeds[-1] if reported_speeds else None
                reported_etas = [part.get("eta_seconds") for part in known if part.get("eta_seconds")]
            else:
                last = list(self.parts.values())[-1]
                done = last.get("done_mb")
                total = last.get("total_mb")
                label = last.get("label") or "Download"
                percent = last.get("percent")
                reported = last.get("speed_mb_s")
            speed = reported
            if done is not None and self._prev_done is not None and self._prev_at is not None and now > self._prev_at:
                instant = (float(done) - float(self._prev_done)) / (now - self._prev_at)
                if instant >= 0:
                    speed = instant if self._speed is None else (0.6 * self._speed + 0.4 * instant)
                    self._speed = speed
            if speed is None:
                speed = reported
            if done is not None:
                self._prev_done = done
                self._prev_at = now
            eta = None
            if reported_etas:
                eta = reported_etas[-1]
            elif speed and total and done is not None and speed > 0:
                eta = max(0.0, (float(total) - float(done)) / float(speed))
            elif not known:
                eta = item.get("eta_seconds")
            eta = shown_eta(eta)
            self.download = {
                "label": label,
                "done_mb": None if done is None else round(float(done), 2),
                "total_mb": None if total is None else round(float(total), 2),
                "speed_mb_s": None if not speed else round(float(speed), 2),
                "eta_seconds": None if eta is None else round(float(eta), 1),
                "percent": None if percent is None else round(float(percent), 1),
            }
        self._emit()

    def _write_line(self, text: str) -> None:
        if self.path is None:
            return
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(text + "\n")
        os.chmod(self.path, 0o600)

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            self._beats += 1
            self._emit()

    def _emit(self) -> None:
        if self.tty is not None and not self._stop.is_set():
            self.tty.write("\r" + self.status_line() + "\x1b[K")
            self.tty.flush()
        if self.on_change is not None:
            self.on_change()
