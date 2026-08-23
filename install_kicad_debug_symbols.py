#!.venv/bin/python
"""
install_kicad_debug_symbols.py — unpacks a KiCad *-dbgsym.tar.zst archive
(downloaded by hand from the kicad-testing symbol server) into a stable,
version-namespaced location and builds a build-id lookup tree gdb can use
automatically, regardless of where the AppImage happens to be mounted.

WHY a build-id tree, not just "unzip next to the binary": the AppImage
mounts itself at a fresh random path every run (/tmp/.mount_XXXXXXXX), so
"debug file lives next to the binary" never lines up twice in a row. A
build-id is a fingerprint baked into both the stripped binary and its debug
file (readelf -n <binary>, or `file <binary>` -> BuildID[sha1]=...) — gdb,
told where a directory of build-id-keyed symbols lives (`set
debug-file-directory`), finds the right debug file for a binary purely by
that fingerprint, independent of any path. Confirmed working 2026-08-23:
API_HANDLER_EDITOR::checkForBusy() resolved to
/src/kicad/common/api/api_handler_editor.cpp:205 through exactly this setup.

Layout produced (default root ~/.local/share/kicad-debug/):
  <root>/<version>/raw/...            -- the archive, unpacked as-is
  <root>/<version>/.build-id/xx/yyyy...debug  -- symlinks into raw/, named
                                          by each file's own build-id

<version> is guessed from the archive filename (strips a leading
"kicad-testing-" and a trailing "-dbgsym.tar.zst") unless --version is
given explicitly, e.g. "kicad-testing-10.0.6.rc2-x86_64-dbgsym.tar.zst" ->
"10.0.6.rc2-x86_64".

Safe to re-run: extraction is skipped (not overwritten) if <root>/<version>/raw
already exists, unless --force. The build-id tree is always rebuilt (cheap,
just symlinks) so re-running after manually dropping extra .debug files
into raw/ picks them up.

Usage:
  python install_kicad_debug_symbols.py ~/Загрузки/kicad-testing-10.0.6.rc2-x86_64-dbgsym.tar.zst
  python install_kicad_debug_symbols.py <archive> --version 10.0.6.rc2-x86_64 --force
  python install_kicad_debug_symbols.py <archive> --debug-root ~/somewhere-else
"""
import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_DEBUG_ROOT = Path.home() / ".local" / "share" / "kicad-debug"


def guess_version(archive_name: str) -> str:
    name = archive_name
    name = re.sub(r"^kicad-testing-", "", name)
    name = re.sub(r"-dbgsym\.tar\.zst$", "", name)
    return name


def extract(archive: Path, raw_dir: Path, force: bool):
    if raw_dir.exists() and not force:
        print(f"[skip] {raw_dir} already exists (use --force to re-extract)")
        return
    if not (shutil.which("unzstd") or shutil.which("zstd")):
        sys.exit("[error] unzstd/zstd not found on PATH — install zstd "
                  "(e.g. apt install zstd) and re-run")
    raw_dir.mkdir(parents=True, exist_ok=True)
    print(f"Extracting {archive} -> {raw_dir} (this takes a while, the "
          f"archive is roughly a gigabyte)...")
    subprocess.run(
        ["tar", "--use-compress-program=unzstd", "-xf", str(archive), "-C", str(raw_dir)],
        check=True,
    )


def build_id_of(path: Path) -> str | None:
    """Reads the build-id fingerprint baked into an ELF file via `file`,
    e.g. "... BuildID[sha1]=8b1acfc2399dc378f99c9e1aa7c599efa00d3d08, ...".
    Returns None for non-ELF files or ELF files without a build-id note."""
    out = subprocess.run(["file", "-b", str(path)], capture_output=True, text=True).stdout
    m = re.search(r"BuildID\[sha1\]=([0-9a-f]+)", out)
    return m.group(1) if m else None


def build_id_tree(raw_dir: Path, build_id_dir: Path) -> tuple[int, int]:
    linked = 0
    skipped = 0
    for debug_file in raw_dir.rglob("*.debug"):
        if not debug_file.is_file():
            continue
        bid = build_id_of(debug_file)
        if not bid:
            skipped += 1
            continue
        sub_dir = build_id_dir / bid[:2]
        sub_dir.mkdir(parents=True, exist_ok=True)
        link = sub_dir / f"{bid[2:]}.debug"
        target = Path(
            __import__("os").path.relpath(debug_file, sub_dir)
        )
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to(target)
        linked += 1
    return linked, skipped


def main():
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("archive", help="Path to the *-dbgsym.tar.zst archive")
    ap.add_argument("--version", default=None,
                     help="Version label for the install directory "
                          "(default: guessed from the archive filename)")
    ap.add_argument("--debug-root", default=str(DEFAULT_DEBUG_ROOT),
                     help=f"Root install directory (default: {DEFAULT_DEBUG_ROOT})")
    ap.add_argument("--force", action="store_true",
                     help="Re-extract even if the version's raw/ directory already exists")
    args = ap.parse_args()

    archive = Path(args.archive).expanduser()
    if not archive.is_file():
        sys.exit(f"[error] {archive} does not exist")

    version = args.version or guess_version(archive.name)
    version_dir = Path(args.debug_root).expanduser() / version
    raw_dir = version_dir / "raw"
    build_id_dir = version_dir / ".build-id"

    extract(archive, raw_dir, args.force)

    linked, skipped = build_id_tree(raw_dir, build_id_dir)
    print(f"build-id tree: {linked} linked, {skipped} skipped (no build-id note)")
    print()
    print(f"Installed under: {version_dir}")
    print("Point gdb at it with:")
    print(f'  set debug-file-directory {version_dir}:/usr/lib/debug')
    print("(analyze_kicad_crash.py does this automatically if crash_config.yaml's")
    print(" linux.debug_symbols names this version)")


if __name__ == "__main__":
    main()
