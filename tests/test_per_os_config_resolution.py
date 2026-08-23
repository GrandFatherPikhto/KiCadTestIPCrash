"""Tests for the per-OS project/boards_dir config resolution.

Covers resolve_runtime_config() added for the "per-os project paths" handoff
(2026-08-23): project/boards_dir/kicad_exe resolve with priority CLI flag ->
per-OS value (windows:/linux:) -> top-level shared fallback, boards_dir
falling back to "test_boards" when nothing is set anywhere.
"""
import importlib.util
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


class _Args:
    """Minimal stand-in for the argparse.Namespace that resolve_runtime_config
    reads project/boards_dir/kicad_exe/flatpak_branch from."""

    def __init__(self, project=None, boards_dir=None, kicad_exe=None, flatpak_branch=None):
        self.project = project
        self.boards_dir = boards_dir
        self.kicad_exe = kicad_exe
        self.flatpak_branch = flatpak_branch


PER_OS_CONFIG = {
    "project": "fallback_pro",
    "boards_dir": "fallback_dir",
    "windows": {
        "project": "win_pro",
        "boards_dir": "win_dir",
        "kicad_exe": "C:\\kicad.exe",
    },
    "linux": {
        "project": "lin_pro",
        "boards_dir": "lin_dir",
        "kicad_exe": "/opt/kicad.AppImage",
        "flatpak_branch": "beta",
    },
}


def test_filled_per_os_config_windows(tool):
    r = tool.resolve_runtime_config(PER_OS_CONFIG, _Args(), os_name="nt")
    assert r == {
        "project": "win_pro",
        "boards_dir": "win_dir",
        "kicad_exe": "C:\\kicad.exe",
        "flatpak_branch": None,
    }


def test_filled_per_os_config_linux(tool):
    r = tool.resolve_runtime_config(PER_OS_CONFIG, _Args(), os_name="posix")
    assert r == {
        "project": "lin_pro",
        "boards_dir": "lin_dir",
        "kicad_exe": "/opt/kicad.AppImage",
        "flatpak_branch": "beta",
    }


def test_flat_config_falls_back_to_top_level(tool):
    flat = {"project": "flat_pro", "boards_dir": "flat_dir"}
    for os_name in ("nt", "posix"):
        r = tool.resolve_runtime_config(flat, _Args(), os_name=os_name)
        assert r["project"] == "flat_pro"
        assert r["boards_dir"] == "flat_dir"
        assert r["kicad_exe"] is None
        assert r["flatpak_branch"] is None


def test_boards_dir_defaults_to_test_boards(tool):
    r = tool.resolve_runtime_config({"project": "flat_pro"}, _Args(), os_name="posix")
    assert r["boards_dir"] == "test_boards"


def test_per_os_section_missing_field_falls_back(tool):
    partial = {
        "project": "fallback_pro",
        "boards_dir": "fallback_dir",
        "linux": {"kicad_exe": "/opt/kicad.AppImage"},
    }
    r = tool.resolve_runtime_config(partial, _Args(), os_name="posix")
    assert r["project"] == "fallback_pro"
    assert r["boards_dir"] == "fallback_dir"
    assert r["kicad_exe"] == "/opt/kicad.AppImage"


def test_cli_overrides_per_os_and_fallback(tool):
    args = _Args(project="cli_pro", boards_dir="cli_dir")
    assert tool.resolve_runtime_config(PER_OS_CONFIG, args, os_name="posix")["project"] == "cli_pro"
    assert tool.resolve_runtime_config(PER_OS_CONFIG, args, os_name="nt")["boards_dir"] == "cli_dir"


def test_empty_config_returns_none_project(tool):
    r = tool.resolve_runtime_config({}, _Args(), os_name="posix")
    assert r["project"] is None
    assert r["boards_dir"] == "test_boards"


def test_real_crash_config_resolves(tool):
    repo_root = Path(__file__).resolve().parent.parent
    config = tool.load_config(str(repo_root / "crash_config.yaml"))
    assert config, "crash_config.yaml parsed empty"
    r = tool.resolve_runtime_config(config, _Args())
    # On Linux the linux: project/boards_dir are still commented out, so the
    # resolution must land on the top-level fallback. Assert only that it
    # resolves to *something*, not which path.
    assert r["project"] is not None
    assert r["boards_dir"] is not None
