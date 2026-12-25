"""The data folder of the Postgres `qod serve` embeds, made ready before the manager opens it.

A PostgreSQL server opens only a folder of its own major version. The manager jar holds the rules and
does the work (`embedded-postgres migrate`: EmbeddedDataFolder and EmbeddedMigration); this module
sees, from file names and one line of text, that there is nothing to do, which is every start but
one, and otherwise runs it, with the PostgreSQL 14 programs it needs.
"""

from __future__ import annotations

import subprocess
import sys
import zipfile
from pathlib import Path

import httpx
import typer

from . import launcher

# What every release without a /postgres/VERSION in its jar bundles.
OLD_MAJOR = 14


class EmbeddedPgError(RuntimeError):
    """The data folder cannot be started on; the message is for the user."""


def bundled_major(jar: Path) -> int | None:
    """The PostgreSQL major version `jar` bundles, or None for a jar that does not say: it bundles
    OLD_MAJOR and has no `embedded-postgres` command."""
    try:
        with zipfile.ZipFile(jar) as z:
            return int(z.read("postgres/VERSION").decode("utf-8").split(".")[0])
    except (KeyError, ValueError, zipfile.BadZipFile):
        return None


def folder_major(pgdata: Path) -> int | None:
    """The major version that made `pgdata`, or None when it does not say (an unfinished initdb)."""
    try:
        return int((pgdata / "PG_VERSION").read_text().split()[0])
    except (OSError, IndexError, ValueError):
        return None


def prepare(root: Path, jar: Path, java: str, env: dict, cache_dir: Path, echo) -> None:
    """Make `root` one the manager of `jar` can start on, or raise EmbeddedPgError.

    Returns at once when `root/pgdata` is of the jar's major version, or when `root` holds no
    `pgdata*` at all. Anything else is the jar's to judge."""
    bundled = bundled_major(jar)
    runs = bundled if bundled is not None else OLD_MAJOR
    pgdata = root / "pgdata"
    found = folder_major(pgdata) if pgdata.is_dir() else None
    if pgdata.is_dir():
        if found is None or found == runs:
            return
    elif not root.is_dir() or not any(root.glob("pgdata*")):
        return

    if bundled is None:
        raise EmbeddedPgError(_older_release(pgdata, found))

    args = ["embedded-postgres", "migrate"]
    if found == OLD_MAJOR:
        echo(
            f"qod: this data folder was made by PostgreSQL {OLD_MAJOR}; moving it to PostgreSQL "
            f"{runs} (once)"
        )
        try:
            args += ["--pg14-bin", str(launcher.ensure_postgres14(cache_dir, echo=echo))]
        except (RuntimeError, OSError, httpx.HTTPError) as e:
            raise EmbeddedPgError(
                f"could not get the PostgreSQL {OLD_MAJOR} programs: {e}. {root} was not touched. "
                "Without network access, set QOD_PG14_BIN to the bin folder of a PostgreSQL "
                f"{OLD_MAJOR}"
            ) from e
    opts = f"-Dstdout.encoding=UTF-8 -Dstderr.encoding=UTF-8 {env.get('JAVA_OPTS', '')}"
    cmd = launcher.build_jar_command(java, str(jar), args, java_opts=opts)
    code = _run(cmd, {**env, "QOD_PG_EMBEDDED_DATA_DIR": str(root)}, echo)
    if code != 0:
        # The jar has said why.
        raise EmbeddedPgError(f"qod serve cannot start on {root} (exit code {code})")
    if found == OLD_MAJOR:
        launcher.discard_postgres14(cache_dir)


def _older_release(pgdata: Path, found: int | None) -> str:
    """A release from before the move, on a folder that a later one moved."""
    what = (
        f"{pgdata} was made by PostgreSQL {found}"
        if found is not None
        else f"{pgdata} is missing, but {pgdata.parent} holds a copy of it"
    )
    return (
        f"{what}, and this QoD release runs PostgreSQL {OLD_MAJOR}: run the newer release. To go "
        f"back for good, rename {pgdata} to another name if it is there, then "
        f"{pgdata.parent / f'pgdata-{OLD_MAJOR}'} to {pgdata}: every change made since the move is "
        "lost"
    )


def _run(cmd: list[str], env: dict, echo) -> int:
    """Run the jar's command, relaying what it prints. It gets a session of its own, so Ctrl-C lands
    on this CLI alone, which ends it with SIGTERM and waits: its shutdown hook stops the two servers
    it runs, and a kill would leave them. On Windows the console hands Ctrl-C to both, and a
    terminate() is a kill, so there it is only waited for."""
    windows = sys.platform == "win32"
    proc = subprocess.Popen(
        cmd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
        errors="replace",
        start_new_session=not windows,
    )
    assert proc.stdout is not None
    try:
        for line in proc.stdout:
            echo(line.rstrip("\r\n"))
        return proc.wait()
    except KeyboardInterrupt:
        echo("qod: stopping...")
        if not windows:
            proc.terminate()
        proc.wait()
        raise typer.Exit(130)
