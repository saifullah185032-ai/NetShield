import os
import stat

import pytest

from app.discovery.scanner import (INTENSITY_ARGS, MAX_EXCLUSIONS, TargetNotAuthorizedError, build_discovery_args,
                                   run_discovery, validate_exclusions, validate_intensity)


def test_intensity_defaults_to_standard_and_is_case_insensitive():
    assert validate_intensity(None) == "standard"
    assert validate_intensity("") == "standard"
    assert validate_intensity(" Quick ") == "quick"


@pytest.mark.parametrize("bad", ["aggressive", "-T5", "quick; rm", "9", "--script vuln"])
def test_unknown_intensity_is_refused_so_callers_can_never_inject_nmap_flags(bad):
    with pytest.raises(ValueError):
        validate_intensity(bad)


def test_exclusions_are_normalized_deduplicated_and_validated():
    assert validate_exclusions(None) == []
    assert validate_exclusions(["192.168.1.1", "192.168.1.1/32", "192.168.1.77/30"]) == ["192.168.1.1/32", "192.168.1.76/30"]


@pytest.mark.parametrize("bad", ["8.8.8.8", "1.1.1.0/24", "::1", "192.168.1.1; ls", "192.168.1.1 -p 1", "abc", ""])
def test_bad_exclusions_are_refused(bad):
    with pytest.raises((ValueError, TargetNotAuthorizedError)):
        validate_exclusions([bad])


def test_exclusions_must_be_a_list_and_are_capped():
    with pytest.raises(ValueError):
        validate_exclusions("192.168.1.1")
    with pytest.raises(ValueError):
        validate_exclusions([f"10.0.0.{i % 250}/32" for i in range(MAX_EXCLUSIONS + 1)])


def test_built_arguments_are_target_last_and_only_from_the_menu():
    args = build_discovery_args("192.168.1.0/24", "thorough", ["192.168.1.1/32", "192.168.1.5/32"])
    assert args == ["-sV", "--version-intensity", "9", "-T3", "--host-timeout", "300s",
                    "-n", "--max-retries", "2", "-v", "--stats-every", "5s",
                    "--exclude", "192.168.1.1/32,192.168.1.5/32", "192.168.1.0/24"]
    assert build_discovery_args("192.168.1.0/24", "standard", []) == [
        "-sV", "-T3", "--host-timeout", "120s", "-n", "--max-retries", "2", "-v", "--stats-every", "5s", "192.168.1.0/24"]
    assert set(INTENSITY_ARGS) == {"quick", "standard", "thorough"}


def test_run_discovery_passes_the_chosen_options_to_nmap(tmp_path, monkeypatch):
    if os.name == "nt":
        return
    record = tmp_path / "args.txt"
    script = tmp_path / "nmap"
    script.write_text(
        "#!/bin/sh\n"
        f"echo \"$@\" > {record}\n"
        "out=\"\"; while [ $# -gt 0 ]; do if [ \"$1\" = \"-oX\" ]; then out=\"$2\"; fi; shift; done\n"
        "echo '<nmaprun></nmaprun>' > \"$out\"\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")

    result = run_discovery("192.168.1.0/24", intensity="quick", exclude=["192.168.1.1"])

    assert result == {"devices": []}
    seen = record.read_text().split()
    assert "--version-intensity" in seen and "2" in seen and "-T4" in seen
    assert "--exclude" in seen and "192.168.1.1/32" in seen
    assert seen[seen.index("-oX") - 1] == "192.168.1.0/24"
