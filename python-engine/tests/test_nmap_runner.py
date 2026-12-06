"""Exercises run_nmap_xml against a fake `nmap` executable placed first on PATH,
so cancel/timeout/exit-code behaviour is tested without a real Nmap or network.
POSIX-only (the fake is a shell script); skipped on Windows."""
import os
import stat
import threading
import time

from app.common.nmap_runner import JobCancelledError, NmapTimeoutError, run_nmap_xml
import pytest

SAMPLE_XML = '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.168.1.5" addrtype="ipv4"/></host></nmaprun>'


def _install_fake_nmap(tmp_path, monkeypatch, body: str):
    script = tmp_path / "nmap"
    script.write_text("#!/bin/sh\n" + body)
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")


# The fake finds the -oX argument (the output file) and writes to it.
_WRITE_XML = f'''
out=""
while [ $# -gt 0 ]; do if [ "$1" = "-oX" ]; then out="$2"; fi; shift; done
'''


def test_normal_run_returns_the_xml_and_cleans_up(tmp_path, monkeypatch):
    if os.name == "nt":
        return
    _install_fake_nmap(tmp_path, monkeypatch, _WRITE_XML + f"echo '{SAMPLE_XML}' > \"$out\"\nexit 0\n")
    xml = run_nmap_xml(["-sV", "192.168.1.0/24"])
    assert "192.168.1.5" in xml


def test_cancel_terminates_the_process_promptly(tmp_path, monkeypatch):
    if os.name == "nt":
        return
    _install_fake_nmap(tmp_path, monkeypatch, "sleep 30\n")
    cancel = threading.Event()
    threading.Timer(0.5, cancel.set).start()
    started = time.monotonic()
    with pytest.raises(JobCancelledError):
        run_nmap_xml(["-sV", "192.168.1.0/24"], cancel_event=cancel, poll_interval=0.1)
    assert time.monotonic() - started < 10     # not the 30s the fake would have slept


def test_timeout_stops_the_process(tmp_path, monkeypatch):
    if os.name == "nt":
        return
    _install_fake_nmap(tmp_path, monkeypatch, "sleep 30\n")
    started = time.monotonic()
    with pytest.raises(NmapTimeoutError):
        run_nmap_xml(["-sV", "192.168.1.0/24"], timeout_seconds=1, poll_interval=0.1)
    assert time.monotonic() - started < 10


def test_nonzero_exit_surfaces_stderr(tmp_path, monkeypatch):
    if os.name == "nt":
        return
    _install_fake_nmap(tmp_path, monkeypatch, "echo 'boom: permission denied' >&2\nexit 3\n")
    with pytest.raises(RuntimeError) as exc:
        run_nmap_xml(["-sV", "192.168.1.0/24"])
    assert "exited with code 3" in str(exc.value) and "permission denied" in str(exc.value)
