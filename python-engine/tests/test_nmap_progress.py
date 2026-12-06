import os
import stat

from app import jobs
from app.common.nmap_runner import NmapProgressParser, run_nmap_xml

SAMPLE_XML = '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.168.1.5" addrtype="ipv4"/></host></nmaprun>'


def _events(text):
    events = []
    NmapProgressParser(lambda pct, eta, detail: events.append((pct, eta, detail))).feed(text)
    return events


def test_the_percent_and_remaining_time_are_read_from_nmaps_stats_line():
    line = "Service scan Timing: About 42.86% done; ETC: 10:12 (0:01:05 remaining)\n"
    assert _events(line) == [(42.86, 65, None)]


def test_a_percent_line_without_an_eta_still_gives_the_percent():
    assert _events("Ping Scan Timing: About 60.00% done\n") == [(60.0, None, None)]


def test_open_ports_and_stages_become_log_details():
    events = _events("Initiating Service scan at 10:00\nDiscovered open port 445/tcp on 192.168.100.10\n")
    assert events == [(None, None, "Nmap: Service scan"), (None, None, "Found open port 445/tcp on 192.168.100.10")]


def test_a_line_split_across_two_chunks_is_only_reported_once_it_is_complete():
    events = []
    parser = NmapProgressParser(lambda pct, eta, detail: events.append(pct))
    parser.feed("Service scan Timing: About 5")
    assert events == []
    parser.feed("0.00% done; ETC: 10:12 (0:00:10 remaining)\n")
    assert events == [50.0]


def test_job_progress_is_clamped_and_keeps_the_detail():
    job = {"progress": 5, "detail": "", "eta_seconds": None}
    jobs.update_progress(job, 150.0, 30, "Found open port 22/tcp on 10.0.0.5")
    assert job["progress"] == 99 and job["eta_seconds"] == 30 and job["detail"].startswith("Found open port")
    jobs.update_progress(job, None, None, None)
    assert job["progress"] == 99, "an event without a percentage must not reset the figure"


def test_run_nmap_xml_reports_progress_from_a_fake_nmap(tmp_path, monkeypatch):
    if os.name == "nt":
        return
    script = tmp_path / "nmap"
    script.write_text("#!/bin/sh\nout=\"\"\nwhile [ $# -gt 0 ]; do if [ \"$1\" = \"-oX\" ]; then out=\"$2\"; fi; shift; done\n"
                      "echo 'Service scan Timing: About 25.00% done; ETC: 10:00 (0:00:30 remaining)'\n"
                      f"echo '{SAMPLE_XML}' > \"$out\"\nexit 0\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    seen = []

    xml = run_nmap_xml(["-sV", "192.168.1.0/24"], on_progress=lambda pct, eta, detail: seen.append((pct, eta)))

    assert "192.168.1.5" in xml
    assert (25.0, 30) in seen


def test_a_host_skipped_for_the_time_limit_is_reported_not_silent():
    events = _events("Skipping host 192.168.100.19 due to host timeout\n")
    assert len(events) == 1
    assert events[0][2].startswith("Skipped 192.168.100.19")
    assert "per-host time limit" in events[0][2]
