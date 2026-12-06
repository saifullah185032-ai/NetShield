"""
Runs Nmap as a tracked subprocess so a job can really be cancelled or timed
out (python-nmap blocks until Nmap finishes, so the previous cancel flag was
only ever checked after the scan was already over).

Arguments are always passed as a list (never a shell string) and callers pass
only values that were validated first (normalized CIDR / IP, digit-only port
list).
"""
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Callable


class NmapNotFoundError(Exception):
    pass


class JobCancelledError(Exception):
    pass


class NmapTimeoutError(Exception):
    pass


def find_nmap() -> str:
    found = shutil.which("nmap")
    if found:
        return found
    for env_name in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(env_name)
        if base:
            candidate = os.path.join(base, "Nmap", "nmap.exe")
            if os.path.isfile(candidate):
                return candidate
    raise NmapNotFoundError(
        "Nmap was not found. Install it from https://nmap.org/download.html and open a new terminal "
        "so PATH picks it up (check with: nmap -V)."
    )


# Nmap prints these lines on stdout (with -v and --stats-every): real progress, not an invented bar.
_PERCENT = re.compile(r"About\s+([0-9]+(?:\.[0-9]+)?)% done(?:; ETC: [^()]*\((\d+):(\d{2}):(\d{2}) remaining\))?")
_OPEN_PORT = re.compile(r"Discovered open port (\d+/(?:tcp|udp)) on ([0-9.]+)")
_STAGE = re.compile(r"^Initiating (.+?) at ")
_SKIPPED = re.compile(r"Skipping host (\S+) due to host timeout")

ProgressCallback = Callable[[float | None, int | None, str | None], None]


class NmapProgressParser:
    """Turns Nmap's stdout into (percent, eta_seconds, detail) events. Feed it text as it arrives; partial lines are kept until complete."""

    def __init__(self, callback: ProgressCallback):
        self._callback = callback
        self._buffer = ""

    def feed(self, text: str) -> None:
        self._buffer += text
        *lines, self._buffer = self._buffer.split("\n")
        for line in lines:
            self._line(line.strip())

    def _line(self, line: str) -> None:
        if not line:
            return
        match = _PERCENT.search(line)
        if match:
            percent = float(match.group(1))
            eta = None
            if match.group(2) is not None:
                eta = int(match.group(2)) * 3600 + int(match.group(3)) * 60 + int(match.group(4))
            self._callback(percent, eta, None)
            return
        match = _OPEN_PORT.search(line)
        if match:
            self._callback(None, None, f"Found open port {match.group(1)} on {match.group(2)}")
            return
        match = _SKIPPED.search(line)
        if match:
            self._callback(None, None, f"Skipped {match.group(1)}: it did not finish within the per-host time limit (it may be missing from the results)")
            return
        match = _STAGE.match(line)
        if match:
            self._callback(None, None, f"Nmap: {match.group(1)}")


def _terminate(proc: subprocess.Popen) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def run_nmap_xml(args: list[str], cancel_event: threading.Event | None = None,
                 timeout_seconds: int = 1800, poll_interval: float = 0.5,
                 on_progress: ProgressCallback | None = None) -> str:
    exe = find_nmap()
    fd, xml_path = tempfile.mkstemp(suffix=".xml", prefix="netshield-nmap-")
    os.close(fd)
    out_fd, out_path = tempfile.mkstemp(suffix=".txt", prefix="netshield-nmap-out-")
    os.close(out_fd)
    parser = NmapProgressParser(on_progress) if on_progress is not None else None
    with tempfile.TemporaryFile() as err_file, open(out_path, "wb") as out_writer, open(out_path, "rb") as out_reader:
        # Nmap's stdout goes to a file that this loop reads as it grows (a separate read handle: a handle shared with the child would share its file position).
        proc = subprocess.Popen([exe, *args, "-oX", xml_path],
                                stdout=out_writer if parser else subprocess.DEVNULL, stderr=err_file)
        try:
            started = time.monotonic()
            while True:
                if parser is not None:
                    parser.feed(out_reader.read().decode("utf-8", errors="replace"))
                return_code = proc.poll()
                if return_code is not None:
                    if parser is not None:
                        parser.feed(out_reader.read().decode("utf-8", errors="replace") + "\n")
                    break
                if cancel_event is not None and cancel_event.is_set():
                    _terminate(proc)
                    raise JobCancelledError("Job cancelled")
                if time.monotonic() - started > timeout_seconds:
                    _terminate(proc)
                    raise NmapTimeoutError(
                        f"Nmap did not finish within {timeout_seconds // 60} minutes and was stopped. "
                        "Try a smaller range."
                    )
                time.sleep(poll_interval)

            if return_code != 0:
                err_file.seek(0)
                detail = err_file.read().decode("utf-8", errors="replace").strip()[:500]
                raise RuntimeError(f"Nmap exited with code {return_code}: {detail}")

            with open(xml_path, encoding="utf-8", errors="replace") as handle:
                return handle.read()
        finally:
            if proc.poll() is None:
                _terminate(proc)
            for leftover in (xml_path, out_path):
                try:
                    os.remove(leftover)
                except OSError:
                    pass
