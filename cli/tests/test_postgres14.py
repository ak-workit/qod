"""The PostgreSQL 14 programs `qod serve` moves an old data folder with: where they come from, and
what is refused. No program is run and nothing is downloaded."""

import hashlib
import io
import re
import sys
import tarfile
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import respx

from qod_cli import launcher

PROGRAMS = ("postgres", "pg_ctl", "pg_dump", "pg_dumpall", "psql")


def _package(name: str, link: str = "libpq.so.5.14") -> bytes:
    """A package laid out as the published ones, a library's version link included."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for member in [*(f"bin/{p}" for p in PROGRAMS), "lib/libpq.so.5.14"]:
            info = tarfile.TarInfo(f"{name}/{member}")
            info.size, info.mode = 1, 0o755
            t.addfile(info, io.BytesIO(b"x"))
        info = tarfile.TarInfo(f"{name}/lib/libpq.so.5")
        info.type, info.linkname = tarfile.SYMTYPE, link
        t.addfile(info)
    return buf.getvalue()


@pytest.fixture(autouse=True)
def no_programs_of_my_own(monkeypatch):
    monkeypatch.delenv("QOD_PG14_BIN", raising=False)


@pytest.fixture
def says(monkeypatch):
    """What `postgres --version` answers; no program is run."""
    answer = SimpleNamespace(returncode=0, stdout="postgres (PostgreSQL) 14.25\n", stderr="")
    monkeypatch.setattr(launcher.subprocess, "run", lambda *a, **kw: answer)
    return answer


@pytest.fixture
def linux(monkeypatch, says):
    """A Linux host with a package made for the test, pinned."""
    body = _package("postgresql-14.25.0-x86_64-unknown-linux-gnu")
    monkeypatch.setitem(
        launcher._POSTGRES14_ASSETS,
        ("linux", "x86_64"),
        ("x86_64-unknown-linux-gnu", hashlib.sha256(body).hexdigest(), 29),
    )
    monkeypatch.setattr(launcher, "_glibc_version", lambda: (2, 34))
    return SimpleNamespace(
        body=body,
        url=f"{launcher._POSTGRES14_BASE_URL}/postgresql-14.25.0-x86_64-unknown-linux-gnu.tar.gz",
    )


@pytest.mark.parametrize(
    "os_name,arch",
    [
        ("darwin", "arm64"),
        ("linux", "x86_64"),
        ("linux", "aarch64"),
        ("win32", "AMD64"),
        ("win32", "ARM64"),
    ],
)
def test_every_supported_platform_has_a_pinned_package(os_name, arch):
    target, sha256, megabytes = launcher._POSTGRES14_ASSETS[
        (os_name, launcher._CANONICAL_ARCH[arch.lower()])
    ]
    assert target and launcher._SHA256_RE.match(sha256) and megabytes > 0


def test_the_package_is_downloaded_checked_and_cached(tmp_path, linux):
    lines = []
    with respx.mock:
        route = respx.get(linux.url).mock(return_value=httpx.Response(200, content=linux.body))
        first = launcher.ensure_postgres14(tmp_path, "linux", "x86_64", echo=lines.append)
        again = launcher.ensure_postgres14(tmp_path, "linux", "x86_64", echo=lines.append)
    assert first == again and first.is_relative_to(tmp_path / "postgres14")
    assert (first / "postgres").is_file()
    assert route.call_count == 1
    assert lines == ["qod: downloading PostgreSQL 14.25 to read it (29 MB)"]
    assert (first.parent / "lib" / "libpq.so.5").read_bytes() == b"x"
    launcher.discard_postgres14(tmp_path)
    assert not (tmp_path / "postgres14").exists()


def test_the_package_is_never_renamed(tmp_path, linux, monkeypatch):
    # Windows refuses to rename a folder while a virus scanner reads a program just unpacked in it.
    def refused(*args, **kw):
        raise PermissionError(5, "Access is denied")

    monkeypatch.setattr(launcher.os, "replace", refused)
    monkeypatch.setattr(launcher.os, "rename", refused)
    # mkdtemp's folder is its owner's alone on Windows, and pg_ctl drops an administrator's rights.
    monkeypatch.setattr(launcher.tempfile, "mkdtemp", refused)
    with respx.mock:
        respx.get(linux.url).mock(return_value=httpx.Response(200, content=linux.body))
        got = launcher.ensure_postgres14(tmp_path, "linux", "x86_64", echo=lambda line: None)
    assert (got / "psql").is_file()


def test_a_package_unpacked_in_part_is_not_used(tmp_path, linux, monkeypatch):
    # The process was killed while it unpacked: every program is there, a library is not.
    monkeypatch.setattr(launcher.shutil, "rmtree", lambda *a, **kw: None)
    real = launcher._extract_tar_gz

    def killed(archive, dest):
        real(archive, dest)
        next(dest.rglob("libpq.so.5.14")).unlink()
        raise KeyboardInterrupt

    with respx.mock:
        respx.get(linux.url).mock(return_value=httpx.Response(200, content=linux.body))
        monkeypatch.setattr(launcher, "_extract_tar_gz", killed)
        with pytest.raises(KeyboardInterrupt):
            launcher.ensure_postgres14(tmp_path, "linux", "x86_64", echo=lambda line: None)
        monkeypatch.setattr(launcher, "_extract_tar_gz", real)
        got = launcher.ensure_postgres14(tmp_path, "linux", "x86_64", echo=lambda line: None)
    assert (got.parent / "lib" / "libpq.so.5.14").is_file()


def test_a_changed_package_is_refused_and_not_kept(tmp_path, linux):
    with respx.mock:
        respx.get(linux.url).mock(return_value=httpx.Response(200, content=linux.body + b"x"))
        with pytest.raises(launcher.IntegrityError):
            launcher.ensure_postgres14(tmp_path, "linux", "x86_64", echo=lambda line: None)
    assert list((tmp_path / "postgres14").iterdir()) == []


@pytest.mark.parametrize("glibc,has", [((2, 31), "2.31"), (None, "another C library")])
def test_an_old_linux_is_told_what_to_do_before_any_download(
    tmp_path, linux, monkeypatch, glibc, has
):
    monkeypatch.setattr(launcher, "_glibc_version", lambda: glibc)
    with respx.mock:  # no route: a download would fail the test
        with pytest.raises(launcher.Postgres14Unavailable, match=re.escape(has)) as e:
            launcher.ensure_postgres14(tmp_path, "linux", "x86_64")
    assert "QOD_PG14_BIN" in str(e.value)


def _own_programs(folder: Path, programs=PROGRAMS) -> Path:
    folder.mkdir()
    suffix = ".exe" if sys.platform == "win32" else ""
    for p in programs:
        (folder / f"{p}{suffix}").write_text("")
    return folder


def test_the_users_own_programs_are_used_and_never_deleted(tmp_path, says, monkeypatch):
    own = _own_programs(tmp_path / "own")
    monkeypatch.setenv("QOD_PG14_BIN", str(own))
    with respx.mock:
        assert launcher.ensure_postgres14(tmp_path / "cache") == own
    launcher.discard_postgres14(tmp_path / "cache")
    assert len(list(own.iterdir())) == len(PROGRAMS)


def test_programs_of_another_major_are_refused(tmp_path, says, monkeypatch):
    says.stdout = "postgres (PostgreSQL) 16.4 (Debian 16.4-1)\n"
    monkeypatch.setenv("QOD_PG14_BIN", str(_own_programs(tmp_path / "own")))
    with pytest.raises(launcher.Postgres14Unavailable, match=r"16\.4"):
        launcher.ensure_postgres14(tmp_path / "cache")


def test_a_folder_without_every_program_is_refused(tmp_path, says, monkeypatch):
    monkeypatch.setenv("QOD_PG14_BIN", str(_own_programs(tmp_path / "own", ("postgres", "psql"))))
    with pytest.raises(launcher.Postgres14Unavailable, match="no pg_ctl, pg_dump, pg_dumpall in"):
        launcher.ensure_postgres14(tmp_path / "cache")


@pytest.mark.parametrize("link,taken", [("libpq.so.5.14", True), ("../../../outside", False)])
def test_a_python_without_extraction_filters_takes_only_links_that_stay_inside(
    tmp_path, monkeypatch, link, taken
):
    monkeypatch.delattr(tarfile, "data_filter", raising=False)
    archive = tmp_path / "a.tar.gz"
    archive.write_bytes(_package("p", link))
    dest = tmp_path / "dest"
    dest.mkdir()
    if taken:
        launcher._extract_tar_gz(archive, dest)
        assert (dest / "p" / "lib" / "libpq.so.5").read_bytes() == b"x"
    else:
        with pytest.raises(RuntimeError, match="unexpected member"):
            launcher._extract_tar_gz(archive, dest)
        assert list(dest.iterdir()) == []
