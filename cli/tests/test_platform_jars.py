"""scripts/release/platform_jars.py cuts the full manager jar into one jar per platform, each without
the other platforms' native files. The release and snapshot workflows publish what it writes, and the
qod CLI downloads the one of its host."""

import hashlib
import importlib.util
import pathlib
import re
import shutil
import sys
import zipfile

import pytest

from qod_cli import launcher

REPO = pathlib.Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("platform_jars", REPO / "scripts/release/platform_jars.py")
platform_jars = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = platform_jars
_spec.loader.exec_module(platform_jars)

needs_zip = pytest.mark.skipif(shutil.which("zip") is None, reason="needs Info-ZIP's zip")

COMMON = ["META-INF/MANIFEST.MF", "ai/starlake/quack/Main.class", "native/VERSION", "postgres/VERSION"]
NATIVES = {
    "linux-x86_64": [
        "libduckdb_java.so_linux_amd64",
        "native/linux-x86_64/libquackwire.so",
        "postgres-linux-x86_64.txz",
        "qod-node/linux-x86_64/qod-node",
    ],
    "linux-aarch64": [
        "libduckdb_java.so_linux_arm64",
        "native/linux-aarch64/libquackwire.so",
        "postgres-linux-arm_64.txz",
        "qod-node/linux-aarch64/qod-node",
    ],
    "osx-aarch64": [
        "libduckdb_java.so_macos_arm64",
        "native/osx-aarch64/libquackwire.dylib",
        "postgres-darwin-arm_64.txz",
        "qod-node/osx-aarch64/qod-node",
    ],
    "windows": [
        "libduckdb_java.so_windows_amd64",
        "native/windows-aarch64/quackwire.dll",
        "native/windows-x86_64/quackwire.dll",
        "postgres-windows-x86_64.txz",
    ],
}
# The manager does not run on musl, so no platform's jar keeps the Alpine package.
UNUSED = ["postgres-linux-x86_64-alpine_linux.txz"]


def _full_jar(folder: pathlib.Path, version: str = "0.20.0", without: tuple[str, ...] = ()) -> pathlib.Path:
    jar = folder / f"quack-on-demand-assembly-{version}.jar"
    names = [*COMMON, *(n for natives in NATIVES.values() for n in natives), *UNUSED]
    with zipfile.ZipFile(jar, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("native/linux-x86_64/", b"")
        for name in names:
            if name not in without:
                z.writestr(name, f"bytes of {name}".encode())
    return jar


def _files(jar: pathlib.Path) -> set[str]:
    with zipfile.ZipFile(jar) as z:
        assert z.testzip() is None
        return {n for n in z.namelist() if not n.endswith("/")}


@needs_zip
def test_each_platform_gets_the_common_files_and_its_own_natives(tmp_path):
    full = _full_jar(tmp_path)
    cut = platform_jars.cut(full, tmp_path / "out")
    assert set(cut) == set(NATIVES)
    for platform, jar in cut.items():
        assert jar.name == f"quack-on-demand-assembly-0.20.0-{platform}.jar"
        assert _files(jar) == {*COMMON, *NATIVES[platform]}
        with zipfile.ZipFile(jar) as z:
            assert z.read("ai/starlake/quack/Main.class") == b"bytes of ai/starlake/quack/Main.class"


@needs_zip
def test_no_folder_of_another_platform_is_left(tmp_path):
    cut = platform_jars.cut(_full_jar(tmp_path), tmp_path / "out")
    with zipfile.ZipFile(cut["windows"]) as z:
        assert "native/linux-x86_64/" not in z.namelist()


@needs_zip
def test_the_full_jar_is_left_as_it_was(tmp_path):
    full = _full_jar(tmp_path)
    before = full.read_bytes()
    platform_jars.cut(full, tmp_path / "out")
    assert full.read_bytes() == before


@needs_zip
def test_each_jar_has_its_sha256_beside_it(tmp_path):
    for jar in platform_jars.cut(_full_jar(tmp_path), tmp_path / "out").values():
        digest = hashlib.sha256(jar.read_bytes()).hexdigest()
        assert jar.with_name(jar.name + ".sha256").read_text() == f"{digest}  {jar.name}\n"


@needs_zip
def test_the_snapshot_keeps_its_stable_name(tmp_path):
    cut = platform_jars.cut(_full_jar(tmp_path, "snapshot"), tmp_path / "out")
    assert cut["osx-aarch64"].name == "quack-on-demand-assembly-snapshot-osx-aarch64.jar"


@needs_zip
@pytest.mark.parametrize("missing", [
    "postgres-darwin-arm_64.txz",
    "libduckdb_java.so_windows_amd64",
    "qod-node/linux-aarch64/qod-node",
    "native/linux-x86_64/libquackwire.so",
])
def test_a_full_jar_missing_a_native_cuts_nothing(tmp_path, missing):
    full = _full_jar(tmp_path, without=(missing,))
    with pytest.raises(platform_jars.CutError, match=re.escape(missing)):
        platform_jars.cut(full, tmp_path / "out")
    assert not (tmp_path / "out").exists() or list((tmp_path / "out").iterdir()) == []


@needs_zip
def test_the_command_line_writes_the_jars_and_names_a_failure(tmp_path, capsys):
    full = _full_jar(tmp_path)
    assert platform_jars.main([str(full), "--out", str(tmp_path / "out")]) == 0
    assert len(list((tmp_path / "out").glob("*.jar"))) == 4
    assert "linux-aarch64" in capsys.readouterr().out
    bad = tmp_path / "bad"
    bad.mkdir()
    assert platform_jars.main([str(_full_jar(bad, without=("postgres-linux-arm_64.txz",))), "--out", str(bad / "out")]) == 1
    assert "postgres-linux-arm_64.txz" in capsys.readouterr().err


def test_the_cli_asks_for_the_platforms_the_release_publishes():
    assert set(launcher.JAR_PLATFORMS) == set(platform_jars.PLATFORMS)
