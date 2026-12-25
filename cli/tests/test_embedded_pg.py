"""`qod serve` on a data folder of another PostgreSQL major: when it is moved, with which programs,
and what stops it. The move itself is the jar's (EmbeddedMigrationSpec)."""

import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import typer

from qod_cli import embedded_pg, launcher


def _jar(path: Path, version: str | None = "18.7.0") -> Path:
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("application.conf", "")
        if version is not None:
            z.writestr("postgres/VERSION", version)
    return path


def _folder(root: Path, name: str, version: str | None) -> Path:
    folder = root / name
    folder.mkdir(parents=True)
    if version is not None:
        (folder / "PG_VERSION").write_text(f"{version}\n")
    return folder


@pytest.fixture
def moved(monkeypatch, tmp_path):
    """Run prepare() with the download and the jar's command stubbed, recording both."""
    seen = SimpleNamespace(cmd=None, env=None, lines=[], fetched=0, code=0)
    downloaded = tmp_path / "cache" / "postgres14" / "14.25.0" / "bin"

    def fetch(cache_dir, echo):
        seen.fetched += 1
        downloaded.mkdir(parents=True, exist_ok=True)
        return downloaded

    def run(cmd, env, echo):
        seen.cmd, seen.env = cmd, env
        return seen.code

    monkeypatch.setattr(launcher, "ensure_postgres14", fetch)
    monkeypatch.setattr(embedded_pg, "_run", run)
    seen.downloaded = downloaded
    seen.root = tmp_path / "pg"
    seen.prepare = lambda jar: embedded_pg.prepare(
        seen.root, jar, "java", {"A": "b"}, tmp_path / "cache", seen.lines.append
    )
    return seen


@pytest.mark.parametrize("version,major", [("18.7.0", 18), ("19.1.0\n", 19), (None, None)])
def test_the_jar_says_which_postgres_it_bundles(tmp_path, version, major):
    assert embedded_pg.bundled_major(_jar(tmp_path / "q.jar", version)) == major


def test_a_file_that_is_no_jar_says_nothing(tmp_path):
    (tmp_path / "q.jar").write_text("")
    assert embedded_pg.bundled_major(tmp_path / "q.jar") is None


@pytest.mark.parametrize(
    "folders",
    [
        {},
        {"pgdata": "18"},
        {"pgdata": "18", "pgdata-14": "14"},
        # An initdb that never ended: the server finishes it, as before.
        {"pgdata": None},
    ],
)
def test_an_ordinary_start_runs_nothing(tmp_path, moved, folders):
    for name, version in folders.items():
        _folder(moved.root, name, version)
    moved.prepare(_jar(tmp_path / "q.jar"))
    assert (moved.cmd, moved.fetched, moved.lines) == (None, 0, [])


def test_a_14_folder_is_moved_with_the_downloaded_programs(tmp_path, moved):
    _folder(moved.root, "pgdata", "14")
    jar = _jar(tmp_path / "q.jar")
    moved.prepare(jar)
    assert moved.cmd[-4:] == ["embedded-postgres", "migrate", "--pg14-bin", str(moved.downloaded)]
    assert moved.cmd[moved.cmd.index("-jar") + 1] == str(jar)
    assert moved.env == {"A": "b", "QOD_PG_EMBEDDED_DATA_DIR": str(moved.root)}
    assert moved.lines == [
        "qod: this data folder was made by PostgreSQL 14; moving it to PostgreSQL 18 (once)"
    ]
    assert not moved.downloaded.exists()


def test_a_failed_move_stops_and_keeps_the_download_for_the_next_try(tmp_path, moved):
    _folder(moved.root, "pgdata", "14")
    moved.code = 2
    with pytest.raises(embedded_pg.EmbeddedPgError, match="exit code 2"):
        moved.prepare(_jar(tmp_path / "q.jar"))
    assert moved.downloaded.exists()


@pytest.mark.parametrize(
    "folders",
    [
        {"pgdata-18.ready": "18", "pgdata-14": "14"},
        {"pgdata-14": "14"},
        {"pgdata": "16"},
    ],
)
def test_anything_else_is_the_jars_to_judge_without_the_programs(tmp_path, moved, folders):
    for name, version in folders.items():
        _folder(moved.root, name, version)
    moved.prepare(_jar(tmp_path / "q.jar"))
    assert moved.cmd[-2:] == ["embedded-postgres", "migrate"]
    assert moved.fetched == 0


@pytest.mark.parametrize(
    "folders,says",
    [
        ({"pgdata": "18", "pgdata-14": "14"}, "was made by PostgreSQL 18"),
        ({"pgdata-14": "14"}, "is missing"),
    ],
)
def test_an_older_release_is_refused_without_running_it(tmp_path, moved, folders, says):
    # Its jar has no such command: it would boot a manager instead.
    for name, version in folders.items():
        _folder(moved.root, name, version)
    with pytest.raises(embedded_pg.EmbeddedPgError, match=says) as e:
        moved.prepare(_jar(tmp_path / "q.jar", None))
    assert "pgdata-14" in str(e.value) and "run the newer release" in str(e.value)
    assert moved.cmd is None


def test_an_older_release_still_starts_on_its_own_folder(tmp_path, moved):
    _folder(moved.root, "pgdata", "14")
    moved.prepare(_jar(tmp_path / "q.jar", None))
    assert (moved.cmd, moved.fetched) == (None, 0)


def test_programs_that_cannot_be_had_leave_the_folder_alone(tmp_path, moved, monkeypatch):
    _folder(moved.root, "pgdata", "14")

    def offline(cache_dir, echo):
        raise httpx.ConnectError("no route")

    monkeypatch.setattr(launcher, "ensure_postgres14", offline)
    with pytest.raises(embedded_pg.EmbeddedPgError, match="QOD_PG14_BIN"):
        moved.prepare(_jar(tmp_path / "q.jar"))
    assert moved.cmd is None


# --- running the jar's command -----------------------------------------------


def test_what_the_command_prints_is_relayed_with_its_exit_code():
    lines = []
    script = "import sys; print('out'); print('err', file=sys.stderr, flush=True); sys.exit(2)"
    assert embedded_pg._run([sys.executable, "-u", "-c", script], None, lines.append) == 2
    assert sorted(lines) == ["err", "out"]


@pytest.mark.skipif(sys.platform == "win32", reason="Windows hands Ctrl-C to the child itself")
def test_ctrl_c_ends_the_command_and_waits_for_its_cleanup(tmp_path):
    done = tmp_path / "done"
    script = (
        "import pathlib, signal, sys, time\n"
        "def stop(*_):\n"
        f"    time.sleep(0.5); pathlib.Path({str(done)!r}).write_text(''); sys.exit(143)\n"
        "signal.signal(signal.SIGTERM, stop)\n"
        "print('copying', flush=True)\n"
        "time.sleep(60)\n"
    )

    def echo(line):
        if line == "copying":
            raise KeyboardInterrupt

    with pytest.raises(typer.Exit) as e:
        embedded_pg._run([sys.executable, "-c", script], None, echo)
    assert e.value.exit_code == 130
    assert done.exists()
