"""Tests for analyze_kicad_crash.py's static-pie symbol-resolution helpers.

The gdb invocations themselves can't run in CI, but the text parsing and the
frame-address -> file -> base resolution are pure and fully testable:
parse_mappings(), parse_unresolved_addresses(), resolve_frame_files() and
translate_path().
"""
import importlib.util
from pathlib import Path

import pytest


def _load_tool_module():
    path = Path(__file__).resolve().parent.parent / "analyze_kicad_crash.py"
    spec = importlib.util.spec_from_file_location("analyze_kicad_crash", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def tool():
    return _load_tool_module()


MAPPINGS_TEXT = """\
      0x7c028be00000     0x7c028c0f0000   0x2f0000        0x0 /tmp/.mount_OLD/shared/bin/_eeschema.kiface
      0x7c028c0f0000     0x7c028d950000  0x1860000   0x2f0000 /tmp/.mount_OLD/shared/bin/_eeschema.kiface
      0x7c0310c00000     0x7c0310cf2000    0xf2000        0x0 /tmp/.mount_OLD/shared/bin/kicad
      0x7ffd00000000     0x7ffd00022000    0x22000        0x0 [stack]
"""


def test_parse_mappings_extracts_file_backed_ranges(tool):
    mappings = tool.parse_mappings(MAPPINGS_TEXT)
    assert mappings == [
        (0x7C028BE00000, 0x7C028C0F0000, "/tmp/.mount_OLD/shared/bin/_eeschema.kiface"),
        (0x7C028C0F0000, 0x7C028D950000, "/tmp/.mount_OLD/shared/bin/_eeschema.kiface"),
        (0x7C0310C00000, 0x7C0310CF2000, "/tmp/.mount_OLD/shared/bin/kicad"),
    ]


def test_parse_unresolved_addresses(tool):
    text = (
        "Program terminated with signal SIGSEGV, Segmentation fault.\n"
        "#0  0x00007c028d70092d in ?? ()\n"
        "#1  API_HANDLER_EDITOR::checkForBusy (...) at api_handler_editor.cpp:207\n"
        "#2  0x00007c030edc4ab9 in ?? ()\n"
    )
    assert tool.parse_unresolved_addresses(text) == [0x7C028D70092D, 0x7C030EDC4AB9]


def test_resolve_frame_files_maps_address_to_file_and_base(tool):
    mappings = tool.parse_mappings(MAPPINGS_TEXT)
    # Crash address inside _eeschema.kiface's second segment; base is the
    # lowest start address of that file's segments.
    files = tool.resolve_frame_files([0x7C028D70092D], mappings)
    assert files == {"/tmp/.mount_OLD/shared/bin/_eeschema.kiface": 0x7C028BE00000}


def test_resolve_frame_files_skips_zero_and_unknown_addresses(tool):
    mappings = tool.parse_mappings(MAPPINGS_TEXT)
    assert tool.resolve_frame_files([0, 0xDEADBEEF], mappings) == {}


def test_translate_path_rewrites_only_old_mount_prefix(tool):
    assert (
        tool.translate_path("/tmp/.mount_OLD/shared/bin/kicad",
                            "/tmp/.mount_OLD", "/tmp/.mount_NEW")
        == "/tmp/.mount_NEW/shared/bin/kicad"
    )
    # Paths outside the old mount prefix stay untouched.
    assert (
        tool.translate_path("/usr/lib/libc.so.6", "/tmp/.mount_OLD", "/tmp/.mount_NEW")
        == "/usr/lib/libc.so.6"
    )


def test_extract_verdict_prefers_symbolized_frame0(tool):
    text = (
        "Program terminated with signal SIGSEGV, Segmentation fault.\n"
        "#0  0x00007c028d70092d in ?? ()\n"          # core-load summary, raw
        "[Current thread is 1 (LWP 55178)]\n"
        "add symbol table from file \".../_eeschema.kiface\" ...\n"
        "#0  0x00007c028d70092d in API_HANDLER_EDITOR::checkForBusy "
        "(this=0x5555708e9e90) at /src/kicad/common/api/api_handler_editor.cpp:207\n"
        "#1  ...\n"
    )
    verdict = tool.extract_verdict(text)
    assert "Program terminated with signal SIGSEGV, Segmentation fault." in verdict
    assert "API_HANDLER_EDITOR::checkForBusy" in verdict
    assert "?? ()" not in verdict


def test_safe_unmount_swallows_timeout(monkeypatch, tool):
    def boom(mount_path, proc):
        raise tool.subprocess.TimeoutExpired(cmd=["x"], timeout=10)

    monkeypatch.setattr(tool, "unmount_appimage", boom)
    # Must not raise.
    tool._safe_unmount("/tmp/.mount_x", None)


def test_analyze_one_writes_report_despite_unmount_failure(monkeypatch, tool, tmp_path):
    class FakeProc:
        pass

    monkeypatch.setattr(tool, "find_old_mount_prefix", lambda core: "/tmp/.mount_OLD")
    monkeypatch.setattr(tool, "mount_appimage", lambda appimage: ("/tmp/.mount_NEW", FakeProc()))
    monkeypatch.setattr(tool, "analyze_core",
                        lambda core, debug_dir, substitute: ("FAKE GDB OUTPUT", {"mod.so": 0x1000}))

    def boom(mount_path, proc):
        raise tool.subprocess.TimeoutExpired(cmd=["x"], timeout=10)

    monkeypatch.setattr(tool, "unmount_appimage", boom)

    config = {"linux": {"kicad_exe": "/x/kicad.AppImage", "debug_symbols": "v"}}
    core = tmp_path / "kicad.123.456.core"
    report = tool.analyze_one(core, config, tmp_path)

    assert report.exists()
    assert "FAKE GDB OUTPUT" in report.read_text()


# ------------------------------------------------- mount readiness probe


def test_probe_mount_ready_true_when_file_readable(monkeypatch, tool):
    class FakeFile:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, n):
            return b"\x7fELF"

    class FakePath:
        def __init__(self, p):
            self.p = p

        def __truediv__(self, other):
            return FakePath(f"{self.p}/{other}")

        def open(self, mode="rb"):
            return FakeFile()

    monkeypatch.setattr(tool, "Path", FakePath)
    assert tool._probe_mount_ready("/tmp/.mount_x") is True


def test_probe_mount_ready_false_on_read_error(monkeypatch, tool):
    class FakePath:
        def __init__(self, p):
            self.p = p

        def __truediv__(self, other):
            return FakePath(f"{self.p}/{other}")

        def open(self, mode="rb"):
            raise OSError("not ready")

    monkeypatch.setattr(tool, "Path", FakePath)
    assert tool._probe_mount_ready("/tmp/.mount_x") is False


def test_wait_mount_ready_true_immediately(monkeypatch, tool):
    monkeypatch.setattr(tool, "_probe_mount_ready", lambda p: True)
    slept = []
    monkeypatch.setattr(tool.time, "sleep", lambda s: slept.append(s))
    monkeypatch.setattr(tool.time, "monotonic", lambda: 0.0)
    assert tool._wait_mount_ready("/tmp/m", timeout_s=5.0) is True
    assert slept == []


def test_wait_mount_ready_polls_until_ready(monkeypatch, tool):
    state = {"n": 0}

    def probe(p):
        state["n"] += 1
        return state["n"] >= 3

    monkeypatch.setattr(tool, "_probe_mount_ready", probe)
    monkeypatch.setattr(tool.time, "sleep", lambda s: None)
    t = {"now": 0.0}

    def mono():
        t["now"] += 0.2
        return t["now"]

    monkeypatch.setattr(tool.time, "monotonic", mono)
    assert tool._wait_mount_ready("/tmp/m", timeout_s=5.0) is True
    assert state["n"] == 3


def test_wait_mount_ready_times_out(monkeypatch, tool):
    monkeypatch.setattr(tool, "_probe_mount_ready", lambda p: False)
    monkeypatch.setattr(tool.time, "sleep", lambda s: None)
    t = {"now": 0.0}

    def mono():
        t["now"] += 0.5
        return t["now"]

    monkeypatch.setattr(tool.time, "monotonic", mono)
    assert tool._wait_mount_ready("/tmp/m", timeout_s=1.0) is False


# ------------------------------------------------------------- file logging


def test_log_writes_to_file_with_timestamp(monkeypatch, tool, tmp_path):
    logfile = tmp_path / "watcher.log"
    tool.configure_file_logging(logfile)
    monkeypatch.setattr(tool.time, "strftime", lambda fmt: "2026-08-23 14:00:00")
    tool.log("hello")
    assert "2026-08-23 14:00:00 hello" in logfile.read_text()


def test_log_is_noop_without_configured_file(monkeypatch, tool):
    monkeypatch.setattr(tool.time, "strftime", lambda fmt: "2026-08-23 14:00:00")
    tool.log("hello")  # must not raise and must not write anywhere
