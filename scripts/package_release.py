#!/usr/bin/env python3
"""Deterministic single-binary release archive and SHA256SUMS builder for VesperOS.

Pure Python 3.9+ stdlib, pure ASCII, zero network imports, reproducible gzip/tar headers.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from typing import Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[1]
SUPPORTED_TARGETS = ("aarch64-apple-darwin", "x86_64-unknown-linux-gnu")


def detect_host_target() -> Optional[str]:
    sys_name = platform.system()
    mach = platform.machine().lower()
    if sys_name == "Darwin" and mach in ("arm64", "aarch64"):
        return "aarch64-apple-darwin"
    if sys_name == "Linux" and mach in ("x86_64", "amd64"):
        return "x86_64-unknown-linux-gnu"
    return None


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def normalize_version(raw: str) -> str:
    ver = raw.strip()
    if ver.startswith("v"):
        ver = ver[1:]
    if not ver or any(ch.isspace() or ch in "/\\" for ch in ver):
        raise ValueError(f"Invalid release version string: {raw!r}")
    return ver


def verify_host_binary_version(binary: Path, expected_version: str) -> str:
    proc = subprocess.run(
        [str(binary), "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Binary --version check failed (rc={proc.returncode}): {proc.stderr.strip()}"
        )
    actual = proc.stdout.strip()
    expected = f"vesper {expected_version}"
    if actual != expected:
        raise RuntimeError(
            f"Binary version mismatch: expected {expected!r}, got {actual!r}"
        )
    return actual


def _add_deterministic_file(tf: tarfile.TarFile, arcname: str, src_path: Path, mode: int) -> None:
    data = src_path.read_bytes()
    ti = tarfile.TarInfo(name=arcname)
    ti.size = len(data)
    ti.mtime = 0
    ti.mode = mode
    ti.type = tarfile.REGTYPE
    ti.uid = 0
    ti.gid = 0
    ti.uname = ""
    ti.gname = ""
    ti.pax_headers = {}
    import io

    tf.addfile(ti, io.BytesIO(data))


def build_release_bundle(
    *,
    binary: Path,
    target: str,
    version: str,
    out_dir: Path,
    repo_root: Path = REPO_ROOT,
) -> Dict[str, object]:
    if target not in SUPPORTED_TARGETS:
        raise ValueError(
            f"Unsupported target {target!r}; expected one of {SUPPORTED_TARGETS}"
        )
    clean_ver = normalize_version(version)
    bin_path = binary.expanduser()
    if not bin_path.is_file():
        raise FileNotFoundError(f"Binary not found: {bin_path}")
    if stat.S_ISLNK(os.lstat(bin_path).st_mode):
        raise ValueError(f"Refusing symlinked release binary: {bin_path}")

    license_path = repo_root / "LICENSE"
    readme_path = repo_root / "README.md"
    installer_src = repo_root / "scripts" / "install.sh"
    for req in (license_path, readme_path, installer_src):
        if not req.is_file():
            raise FileNotFoundError(f"Required release input missing: {req}")

    host_target = detect_host_target()
    verified_version_output: Optional[str] = None
    if host_target == target:
        verified_version_output = verify_host_binary_version(bin_path, clean_ver)

    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"vesper-v{clean_ver}-{target}"
    tarball_name = f"{stem}.tar.gz"
    tarball_dest = out_dir / tarball_name

    fd, tmp_tar = tempfile.mkstemp(prefix=f".{tarball_name}.tmp_", dir=str(out_dir))
    os.close(fd)
    try:
        with open(tmp_tar, "wb") as raw_fh:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz_fh:
                with tarfile.open(mode="w", fileobj=gz_fh, format=tarfile.USTAR_FORMAT) as tf:
                    dir_info = tarfile.TarInfo(name=stem)
                    dir_info.type = tarfile.DIRTYPE
                    dir_info.mode = 0o755
                    dir_info.mtime = 0
                    dir_info.uid = 0
                    dir_info.gid = 0
                    dir_info.uname = ""
                    dir_info.gname = ""
                    tf.addfile(dir_info)
                    _add_deterministic_file(tf, f"{stem}/LICENSE", license_path, 0o644)
                    _add_deterministic_file(tf, f"{stem}/README.md", readme_path, 0o644)
                    _add_deterministic_file(tf, f"{stem}/vesper", bin_path, 0o755)
        os.chmod(tmp_tar, 0o644)
        os.replace(tmp_tar, str(tarball_dest))
    except Exception:
        if os.path.exists(tmp_tar):
            os.unlink(tmp_tar)
        raise

    installer_dest = out_dir / "install.sh"
    fd_inst, tmp_inst = tempfile.mkstemp(prefix=".install.sh.tmp_", dir=str(out_dir))
    try:
        with os.fdopen(fd_inst, "wb") as fh:
            fh.write(installer_src.read_bytes())
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_inst, 0o755)
        os.replace(tmp_inst, str(installer_dest))
    except Exception:
        if os.path.exists(tmp_inst):
            os.unlink(tmp_inst)
        raise

    asset_names: List[str] = sorted(
        p.name
        for p in out_dir.iterdir()
        if p.is_file()
        and not p.name.startswith(".")
        and (
            (p.name.startswith("vesper-v") and p.name.endswith(".tar.gz"))
            or p.name == "install.sh"
        )
    )
    checksum_lines: List[str] = []
    checksums_map: Dict[str, str] = {}
    for name in asset_names:
        dig = sha256_file(out_dir / name)
        checksums_map[name] = dig
        checksum_lines.append(f"{dig}  {name}")

    checksums_dest = out_dir / "SHA256SUMS.txt"
    checksums_dest.write_text("\n".join(checksum_lines) + "\n", encoding="ascii")

    return {
        "ok": True,
        "version": clean_ver,
        "target": target,
        "tarball": str(tarball_dest),
        "tarball_sha256": checksums_map[tarball_name],
        "installer": str(installer_dest),
        "checksums_file": str(checksums_dest),
        "assets": checksums_map,
        "host_version_verified": verified_version_output is not None,
        "verified_version_output": verified_version_output,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Package a deterministic VesperOS single-binary release archive and SHA256SUMS.txt."
    )
    parser.add_argument("--binary", type=Path, required=True, help="Path to compiled vesper binary.")
    parser.add_argument(
        "--target",
        choices=SUPPORTED_TARGETS,
        required=True,
        help="Target platform triple.",
    )
    parser.add_argument("--version", type=str, required=True, help="Release SemVer (e.g. 0.0.17).")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for release assets.")
    parser.add_argument("--json", action="store_true", help="Emit JSON build manifest to stdout.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        res = build_release_bundle(
            binary=args.binary,
            target=args.target,
            version=args.version,
            out_dir=args.out_dir,
        )
    except Exception as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"Packaged {res['tarball']} ({res['tarball_sha256']})")
        print(f"Updated  {res['checksums_file']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
