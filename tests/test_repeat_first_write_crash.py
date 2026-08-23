# test_repeat_first_write_crash.py
"""Tests for repeat_first_write_crash.py.

The script itself drives a real KiCad instance, so it can't be run in CI.
What CAN be tested in isolation is the process-verification logic added
2026-08-22: _list_kicad_pids() (the tasklist/psutil enumeration) and
wait_until_dead() (polling that list until every kicad process is gone).
Both are tested here against mocked PID sources, with time fully mocked so
the tests don't actually sleep.
"""
import importlib.util
import os
import sys
from pathlib import Path

import pytest


def _load_tool_module():
    """Load repeat_first_write_crash.py by file path — it's a standalone
    script (not a package), so it can't be imported by module name."""
    path = Path(__file__).resolve().parent.parent / "repeat_first_write_crash.py"
    spec = importlib.util.spec_from_file_location("repeat_first_write_crash", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def tool():
    return _load_tool_module()


# ---------------------------------------------------------- _list_kicad_pids


def test_list_kicad_pids_windows_parses_tasklist_csv(monkeypatch, tool):
    fake_stdout = (
        '"kicad.exe","1234","Console","1","12,345 K"\r\n'
        '"kicad.exe","5678","Console","1","12,345 K"\r\n'
    )

    def fake_run(cmd, capture_output=False, text=False, timeout=None):
        assert cmd[0] == "tasklist"
        assert capture_output and text and timeout == 10
        return type("R", (), {"stdout": fake_stdout})()

    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setattr(tool.subprocess, "run", fake_run)

    assert tool._list_kicad_pids() == [1234, 5678]


def test_list_kicad_pids_windows_ignores_non_kicad_lines(monkeypatch, tool):
    fake_stdout = (
        '"kicad.exe","1234","Console","1","12,345 K"\r\n'
        '"notepad.exe","9999","Console","1","5,000 K"\r\n'
    )

    def fake_run(cmd, capture_output=False, text=False, timeout=None):
        return type("R", (), {"stdout": fake_stdout})()

    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setattr(tool.subprocess, "run", fake_run)

    assert tool._list_kicad_pids() == [1234]


def test_list_kicad_pids_psutil_matches_exact_image_name_only(monkeypatch, tool):
    class _Proc:
        def __init__(self, pid, name, cmdline=None, status="sleeping"):
            self.pid = pid
            self.info = {"name": name, "cmdline": cmdline, "status": status}

    class _FakePsutil:
        def process_iter(self, attrs):
            return [
                _Proc(101, "kicad", ["/tmp/.mount_x/bin/kicad", "/p.kicad_pro"]),
                # AppImage runtime wrapper: psutil name() is the full AppImage
                # filename; `pkill -x kicad` does NOT signal it (its kernel
                # comm is "kicad-testing-1", not "kicad"). Must NOT count as
                # a live kicad — this is the 2026-08-23 false "zombie".
                _Proc(202, "kicad-testing-10.0.6.rc2-x86_64.AppImage",
                      [".../kicad-testing-10.0.6.rc2-x86_64.AppImage", "/p.kicad_pro"]),
                # A differently-named build: not killable by pkill -x kicad
                # either, so it must not be waited on as a kicad process.
                _Proc(303, "KICAD_NIGHTLY", ["kicad-nightly"]),
                _Proc(404, "notepad.exe", ["notepad.exe"]),
                _Proc(505, None, None),
                # Our own tooling: "kicad" in the filename but not the image
                # name — must not count (previously hung wait_until_dead()).
                _Proc(606, "analyze_kicad_crash.py",
                      [".venv/bin/python", "./analyze_kicad_crash.py"]),
                # A defunct kicad (dead, unreaped by the AppImage wrapper)
                # must not be waited on — live evidence 2026-08-23.
                _Proc(707, "kicad", ["/tmp/.mount_x/bin/kicad", "/p.kicad_pro"],
                      status="zombie"),
            ]

    monkeypatch.setattr(os, "name", "posix")
    monkeypatch.setitem(sys.modules, "psutil", _FakePsutil())

    assert tool._list_kicad_pids() == [101]


def test_list_kicad_pids_returns_empty_on_enumeration_error(monkeypatch, tool):
    def fake_run(cmd, capture_output=False, text=False, timeout=None):
        raise OSError("tasklist not available")

    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setattr(tool.subprocess, "run", fake_run)

    assert tool._list_kicad_pids() == []


# ------------------------------------------------------------- wait_until_dead


def test_wait_until_dead_true_when_nothing_running(monkeypatch, tool):
    monkeypatch.setattr(tool, "_list_kicad_pids", lambda: [])

    assert tool.wait_until_dead(timeout_s=1.0, poll_s=0.5) is True


def test_wait_until_dead_true_when_process_disappears(monkeypatch, tool):
    calls = {"n": 0}

    def fake_pids():
        calls["n"] += 1
        return [111] if calls["n"] == 1 else []

    monkeypatch.setattr(tool, "_list_kicad_pids", fake_pids)
    monkeypatch.setattr(tool.time, "sleep", lambda s: None)
    monkeypatch.setattr(tool.time, "monotonic", lambda: 0.0)

    assert tool.wait_until_dead(timeout_s=5.0, poll_s=0.5) is True
    assert calls["n"] == 2


def test_wait_until_dead_false_when_survivor_persists(monkeypatch, tool):
    t = {"now": 0.0}

    def fake_monotonic():
        t["now"] += 0.6
        return t["now"]

    monkeypatch.setattr(tool, "_list_kicad_pids", lambda: [999])
    monkeypatch.setattr(tool.time, "sleep", lambda s: None)
    monkeypatch.setattr(tool.time, "monotonic", fake_monotonic)

    # Timeout 1.0s, clock advances 0.6s per call: first poll sees a survivor
    # (remaining 0.4s > 0), second poll crosses the deadline -> False.
    assert tool.wait_until_dead(timeout_s=1.0, poll_s=0.5) is False


def test_wait_until_dead_true_when_survivor_dies_at_deadline(monkeypatch, tool):
    """Edge case behind the final re-check: the loop times out with a
    survivor, but the process dies right at the deadline, so the last
    (post-loop) enumeration sees it gone -> True."""
    t = {"now": 0.0}

    def fake_monotonic():
        t["now"] += 0.6
        return t["now"]

    calls = {"n": 0}

    def fake_pids():
        calls["n"] += 1
        # First two calls are the in-loop polls (survivor), the third is the
        # post-deadline re-check (gone).
        return [777] if calls["n"] <= 2 else []

    monkeypatch.setattr(tool, "_list_kicad_pids", fake_pids)
    monkeypatch.setattr(tool.time, "sleep", lambda s: None)
    monkeypatch.setattr(tool.time, "monotonic", fake_monotonic)

    assert tool.wait_until_dead(timeout_s=1.0, poll_s=0.5) is True


# ------------------------------------------------------------- file logging


def test_log_writes_to_file_with_timestamp(monkeypatch, tool, tmp_path):
    logfile = tmp_path / "crash.log"
    tool.configure_file_logging(logfile)
    monkeypatch.setattr(tool.time, "strftime", lambda fmt: "2026-08-23 14:00:00")
    tool.log("hello")
    assert "2026-08-23 14:00:00 hello" in logfile.read_text()


def test_log_is_noop_without_configured_file(tool):
    tool.log("hello")  # must not raise and must not write anywhere


# ------------------------------------------------- coredump_filter


def test_coredump_filter_helper_enables_bit_2(tool):
    # Kernel default 0x33 + bit 2 (private-file-backed) = 0x37.
    assert tool._coredump_filter_with_file_backed(0x33) == 0x37


def test_coredump_filter_helper_idempotent(tool):
    assert tool._coredump_filter_with_file_backed(0x37) == 0x37
    assert tool._coredump_filter_with_file_backed(0x3f) == 0x3f


def test_coredump_filter_helper_preserves_other_bits(tool):
    # 0x3b already has bits 0,1,3,4,5; adding bit 2 must yield 0x3f exactly.
    assert tool._coredump_filter_with_file_backed(0x3b) == 0x3f


def test_raise_coredump_filter_writes_hex_with_0x_prefix(monkeypatch, tool):
    calls = {}

    class FakePath:
        def __init__(self, p):
            self.p = p
            calls["path"] = p

        def read_text(self):
            return "00000033"

        def write_text(self, data):
            calls["written"] = data

    monkeypatch.setattr(tool, "Path", FakePath)
    tool.raise_coredump_filter()

    assert calls["path"] == "/proc/self/coredump_filter"
    # Must be "0x37", not "00000037": the proc handler parses a leading "0"
    # as octal, turning "00000037" into 0x1f instead of the intended 0x37.
    assert calls["written"] == "0x37\n"
