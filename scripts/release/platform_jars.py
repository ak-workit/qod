#!/usr/bin/env python3
"""Cut the full manager jar into one jar per platform.

The jar `sbt assembly` builds holds the native files of every platform (DuckDB's JDBC library, the
embedded PostgreSQL, qod-node, libquackwire), more than half its size. Each jar written here keeps
the common files and one platform's, so the qod CLI and run-jar download only what the host runs:

    scripts/release/platform_jars.py distrib/quack-on-demand-assembly-X.Y.Z.jar --out <dir>

writes <dir>/quack-on-demand-assembly-X.Y.Z-<platform>.jar and its .sha256 for each of PLATFORMS.
The full jar stays as it is and is still published: a qod CLI of 0.19.0 or earlier asks the latest
release for it. A native file missing from the full jar is an error and nothing is written, so a
platform never gets a jar that cannot start.

Needs Info-ZIP's zip, which copies the kept entries without compressing them again. Standard library
only: the release workflow runs it with the runner's python3.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

# The native files each platform's jar must keep. The names are the CLI's JAR_PLATFORMS. Windows has
# one jar for both architectures and no qod-node: its qod-node.exe is a release asset of its own.
PLATFORMS: dict[str, tuple[str, ...]] = {
    "linux-x86_64": (
        "libduckdb_java.so_linux_amd64",
        "native/linux-x86_64/libquackwire.so",
        "postgres-linux-x86_64.txz",
        "qod-node/linux-x86_64/qod-node",
    ),
    "linux-aarch64": (
        "libduckdb_java.so_linux_arm64",
        "native/linux-aarch64/libquackwire.so",
        "postgres-linux-arm_64.txz",
        "qod-node/linux-aarch64/qod-node",
    ),
    "osx-aarch64": (
        "libduckdb_java.so_macos_arm64",
        "native/osx-aarch64/libquackwire.dylib",
        "postgres-darwin-arm_64.txz",
        "qod-node/osx-aarch64/qod-node",
    ),
    "windows": (
        "libduckdb_java.so_windows_amd64",
        "native/windows-aarch64/quackwire.dll",
        "native/windows-x86_64/quackwire.dll",
        "postgres-windows-x86_64.txz",
    ),
}

# Every entry that belongs to one platform, a platform no jar is cut for included (PostgreSQL's Alpine
# package). native/VERSION and postgres/VERSION are common.
_NATIVE = re.compile(r"libduckdb_java\.so_.+|postgres-.+\.txz|(?:native|qod-node)/[^/]+/.*")


class CutError(Exception):
    """The full jar cannot be cut."""


def _entries(jar: Path) -> dict[str, tuple[int, int]]:
    with zipfile.ZipFile(jar) as z:
        return {i.filename: (i.CRC, i.file_size) for i in z.infolist()}


def _sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def cut(full: Path, out: Path) -> dict[str, Path]:
    """Write each platform's jar and its .sha256.

    Args:
        full: The jar sbt assembly built.
        out: The folder to write to, made when missing.

    Returns:
        The jar written for each platform.

    Raises:
        CutError: When the full jar lacks a native file, or zip did not leave exactly the entries asked for.
    """
    entries = _entries(full)
    missing = [name for natives in PLATFORMS.values() for name in natives if name not in entries]
    if missing:
        raise CutError(f"{full.name} holds no {', '.join(missing)}")
    natives = [name for name in entries if _NATIVE.fullmatch(name)]
    out.mkdir(parents=True, exist_ok=True)
    jars: dict[str, Path] = {}
    for platform, own in PLATFORMS.items():
        folders = {name.rsplit("/", 1)[0] + "/" for name in own if "/" in name}
        drop = [name for name in natives if name not in own and name not in folders]
        jar = out / f"{full.stem}-{platform}.jar"
        shutil.copyfile(full, jar)
        done = subprocess.run(["zip", "-q", "-d", str(jar), *drop], capture_output=True, text=True, check=False)
        kept = {name: what for name, what in entries.items() if name not in drop}
        if done.returncode != 0 or _entries(jar) != kept:
            jar.unlink()
            raise CutError(f"zip could not cut {jar.name}: {(done.stdout + done.stderr).strip()}")
        jar.with_name(f"{jar.name}.sha256").write_text(f"{_sha256_of(jar)}  {jar.name}\n", encoding="utf-8")
        jars[platform] = jar
    return jars


def main(argv: list[str] | None = None) -> int:
    """Cut the jar named on the command line; see the module docstring."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("jar", type=Path, help="the full jar")
    parser.add_argument("--out", type=Path, required=True, help="the folder to write the jars to")
    args = parser.parse_args(argv)
    try:
        jars = cut(args.jar, args.out)
    except (CutError, OSError, zipfile.BadZipFile) as e:
        sys.stderr.write(f"platform_jars: {e}\n")
        return 1
    for platform, jar in jars.items():
        sys.stdout.write(f"{platform}: {jar.name} ({jar.stat().st_size / 1e6:.0f} MB)\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
