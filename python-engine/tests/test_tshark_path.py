import os

from app.traffic import capture


def test_tshark_on_path_is_used(monkeypatch):
    monkeypatch.setattr(capture.shutil, "which", lambda name: r"C:\\tools\\tshark.exe")
    assert capture.find_tshark() == r"C:\\tools\\tshark.exe"


def test_default_wireshark_folder_is_used_when_not_on_path(monkeypatch, tmp_path):
    folder = tmp_path / "Wireshark"
    folder.mkdir()
    exe = folder / "tshark.exe"
    exe.write_text("x")
    monkeypatch.setattr(capture.shutil, "which", lambda name: None)
    monkeypatch.setenv("ProgramFiles", str(tmp_path))
    monkeypatch.delenv("ProgramFiles(x86)", raising=False)
    assert capture.find_tshark() == str(exe)


def test_bare_name_is_returned_when_nothing_is_found(monkeypatch, tmp_path):
    monkeypatch.setattr(capture.shutil, "which", lambda name: None)
    monkeypatch.setenv("ProgramFiles", str(tmp_path))
    monkeypatch.delenv("ProgramFiles(x86)", raising=False)
    assert capture.find_tshark() == "tshark"
