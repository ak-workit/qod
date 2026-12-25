"""The qod CLI downloads its own platform's manager jar, which holds no other platform's native files,
and still runs a release that has only the full jar, or a full jar already in the cache."""

import hashlib
import pathlib

import httpx
import pytest
import respx

from qod_cli import launcher

SMALL = b"one platform's jar"
FULL = b"every platform's jar"


def _serve(name: str, body: bytes, sha: str | None = None):
    url = f"https://github.com/starlake-ai/quack-on-demand/releases/download/v0.20.0/{name}"
    digest = sha or hashlib.sha256(body).hexdigest()
    respx.get(url + ".sha256").mock(return_value=httpx.Response(200, text=f"{digest}  {name}\n"))
    return respx.get(url).mock(return_value=httpx.Response(200, content=body))


def _answer(name: str, status: int):
    url = f"https://github.com/starlake-ai/quack-on-demand/releases/download/v0.20.0/{name}.sha256"
    return respx.get(url).mock(return_value=httpx.Response(status))


@pytest.fixture
def on_linux(monkeypatch):
    monkeypatch.setattr(launcher, "jar_platform", lambda *a, **kw: "linux-x86_64")


@pytest.mark.parametrize("os_name,machine,platform", [
    ("linux", "x86_64", "linux-x86_64"),
    ("linux", "aarch64", "linux-aarch64"),
    ("darwin", "arm64", "osx-aarch64"),
    ("win32", "AMD64", "windows"),
    ("win32", "ARM64", "windows"),
    # No jar is cut for these: they get the full one.
    ("darwin", "x86_64", None),
    ("linux", "riscv64", None),
    ("freebsd14", "amd64", None),
])
def test_the_platform_of_a_host(os_name, machine, platform):
    assert launcher.jar_platform(os_name, machine) == platform


def test_a_platform_jar_is_named_after_its_platform():
    assert launcher.jar_name("0.20.0", "windows") == "quack-on-demand-assembly-0.20.0-windows.jar"
    assert launcher.jar_url("0.20.0", "osx-aarch64") == (
        "https://github.com/starlake-ai/quack-on-demand/releases/download/v0.20.0/"
        "quack-on-demand-assembly-0.20.0-osx-aarch64.jar"
    )


@respx.mock
def test_the_hosts_own_jar_is_downloaded(tmp_path, on_linux):
    _serve("quack-on-demand-assembly-0.20.0-linux-x86_64.jar", SMALL)
    jar = launcher.ensure_jar("0.20.0", cache_dir=tmp_path)
    assert jar == tmp_path / "quack-on-demand-assembly-0.20.0-linux-x86_64.jar"
    assert jar.read_bytes() == SMALL


@respx.mock
def test_a_release_without_platform_jars_gives_its_full_jar(tmp_path, on_linux):
    _answer("quack-on-demand-assembly-0.20.0-linux-x86_64.jar", 404)
    _serve("quack-on-demand-assembly-0.20.0.jar", FULL)
    jar = launcher.ensure_jar("0.20.0", cache_dir=tmp_path)
    assert jar == tmp_path / "quack-on-demand-assembly-0.20.0.jar"
    assert jar.read_bytes() == FULL


@respx.mock
def test_a_host_no_jar_is_cut_for_gets_the_full_jar(tmp_path, monkeypatch):
    monkeypatch.setattr(launcher, "jar_platform", lambda *a, **kw: None)
    _serve("quack-on-demand-assembly-0.20.0.jar", FULL)
    assert launcher.ensure_jar("0.20.0", cache_dir=tmp_path).read_bytes() == FULL


@respx.mock
def test_a_github_error_is_not_read_as_a_missing_platform_jar(tmp_path, on_linux):
    _answer("quack-on-demand-assembly-0.20.0-linux-x86_64.jar", 503)
    full = _serve("quack-on-demand-assembly-0.20.0.jar", FULL)
    with pytest.raises(httpx.HTTPStatusError):
        launcher.ensure_jar("0.20.0", cache_dir=tmp_path)
    assert not full.called


@respx.mock
def test_a_platform_jar_failing_its_digest_is_refused_not_replaced(tmp_path, on_linux):
    _serve("quack-on-demand-assembly-0.20.0-linux-x86_64.jar", SMALL, sha="0" * 64)
    full = _serve("quack-on-demand-assembly-0.20.0.jar", FULL)
    with pytest.raises(launcher.IntegrityError):
        launcher.ensure_jar("0.20.0", cache_dir=tmp_path)
    assert not full.called
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("name", [
    "quack-on-demand-assembly-0.20.0-linux-x86_64.jar",
    "quack-on-demand-assembly-0.20.0.jar",
])
def test_a_cached_jar_of_either_kind_needs_no_network(tmp_path, on_linux, name):
    (tmp_path / name).write_bytes(b"cached")
    with respx.mock:  # no route: any request would fail
        assert launcher.ensure_jar("0.20.0", cache_dir=tmp_path) == tmp_path / name


@respx.mock
def test_another_platforms_cached_jar_is_not_run(tmp_path, on_linux):
    """A home folder shared between machines can hold several platforms' jars."""
    (tmp_path / "quack-on-demand-assembly-0.20.0-osx-aarch64.jar").write_bytes(b"a mac's")
    _serve("quack-on-demand-assembly-0.20.0-linux-x86_64.jar", SMALL)
    assert launcher.cached_jar_versions(tmp_path) == []
    assert launcher.ensure_jar("0.20.0", cache_dir=tmp_path).read_bytes() == SMALL


def test_a_version_cached_as_both_jars_is_listed_once(tmp_path, on_linux):
    for name in ("0.19.0.jar", "0.20.0.jar", "0.20.0-linux-x86_64.jar", "0.21.0-linux-x86_64.jar", "snapshot.jar"):
        (tmp_path / f"quack-on-demand-assembly-{name}").write_bytes(b"jar")
    assert launcher.cached_jar_versions(tmp_path) == ["0.19.0", "0.20.0", "0.21.0"]
    assert launcher.newest_cached_jar(tmp_path) == "0.21.0"


@pytest.mark.parametrize("name,release", [
    ("quack-on-demand-assembly-0.20.0-windows.jar", "v0.20.0"),
    ("quack-on-demand-assembly-0.20.0.jar", "v0.20.0"),
    ("quack-on-demand-assembly-snapshot-windows.jar", "snapshot"),
    ("quack-on-demand-assembly-0.20.0-mine.jar", "snapshot"),
])
def test_the_node_release_is_read_from_a_platform_jar_too(name, release):
    assert launcher.node_release(pathlib.Path(name)) == release
