"""scripts/run-jar.sh and run-jar.ps1 download the host's own platform's jar, and the full one from a
release that has no platform jar. Their download function runs here against a local HTTP server, with
the real curl and PowerShell, whose answers to a missing file are what the choice rests on."""

import hashlib
import http.server
import os
import pathlib
import re
import shutil
import subprocess
import sys
import threading

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
POWERSHELL = shutil.which("powershell.exe" if sys.platform == "win32" else "pwsh")

SMALL = "quack-on-demand-assembly-0.20.0-{}.jar"
FULL = "quack-on-demand-assembly-0.20.0.jar"


def _function(script: str, name: str) -> str:
    """The source of one function of a script: from its first line to the brace that closes it at the
    same indentation."""
    text = (ROOT / "scripts" / script).read_text(encoding="utf-8")
    found = re.search(rf"^( *)(?:function )?{re.escape(name)}\b[^\n]*\{{\n.*?^\1\}}$", text, re.M | re.S)
    assert found, f"{script} has no function {name}"
    return found.group(0)


def _bash(url: str, cache: pathlib.Path, system: str = "Linux", machine: str = "x86_64"):
    functions = "\n".join(_function("run-jar.sh", f) for f in ("sha256_of", "jar_is_current", "jar_platform", "fetch_jar"))
    harness = (
        f"set -euo pipefail\nuname() {{ [[ $1 == -s ]] && echo {system} || echo {machine}; }}\n"
        f"ASSEMBLY=quack-on-demand-assembly\nJAR_CACHE_DIR='{cache}'\n{functions}\n"
        f"if fetch_jar '{url}' 0.20.0; then echo \"JAR=$JAR\"; else echo FAILED; fi\n"
    )
    return subprocess.run(["bash", "-c", harness], capture_output=True, text=True, timeout=60)


def _powershell(url: str, cache: pathlib.Path):
    functions = "\n".join(_function("run-jar.ps1", f) for f in ("Test-AssetCurrent", "Get-ReleaseJar"))
    harness = (
        "$ErrorActionPreference = 'Stop'\n$ProgressPreference = 'SilentlyContinue'\n"
        f"$Assembly = 'quack-on-demand-assembly'\n$JarCacheDir = '{cache}'\n{functions}\n"
        f"$jar = Get-ReleaseJar '{url}' '0.20.0'\nif ($jar) {{ \"JAR=$jar\" }} else {{ 'FAILED' }}\n"
    )
    script = cache.parent / "harness.ps1"
    script.write_text(harness, encoding="utf-8")
    # A person starts run-jar.ps1 from their own shell. Here a CI step's PowerShell 7 would hand its
    # PSModulePath down through pytest, where Windows PowerShell finds no Get-FileHash.
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    return subprocess.run(
        [POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
        capture_output=True, text=True, timeout=120, env=env,
    )


RUNNERS = [
    pytest.param(_bash, "linux-x86_64", id="run-jar.sh",
                 marks=pytest.mark.skipif(sys.platform == "win32", reason="bash script")),
    pytest.param(_powershell, "windows", id="run-jar.ps1",
                 marks=pytest.mark.skipif(POWERSHELL is None, reason="needs PowerShell")),
]


class Release:
    """A release's download folder. A name in `broken` answers 503."""

    def __init__(self, folder: pathlib.Path):
        self.folder, self.broken, self.asked = folder, set(), []
        release = self

        class Handler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, directory=str(folder), **kwargs)

            def do_GET(self):
                name = self.path.lstrip("/")
                release.asked.append(name)
                if name in release.broken:
                    self.send_error(503)
                else:
                    super().do_GET()

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def publish(self, name: str, body: bytes = b"") -> bytes:
        body = body or f"bytes of {name}".encode()
        (self.folder / name).write_bytes(body)
        (self.folder / f"{name}.sha256").write_text(f"{hashlib.sha256(body).hexdigest()}  {name}\n")
        return body


@pytest.fixture
def release(tmp_path):
    folder = tmp_path / "release"
    folder.mkdir()
    r = Release(folder)
    yield r
    r.server.shutdown()
    r.server.server_close()


@pytest.fixture
def cache(tmp_path):
    folder = tmp_path / "cache"
    folder.mkdir()
    return folder


def _jar(result) -> str:
    assert result.returncode == 0, result.stderr
    found = re.search(r"^JAR=(.*)$", result.stdout, re.M)
    return pathlib.PurePath(found.group(1).strip()).name if found else result.stdout


@pytest.mark.parametrize("run,platform", RUNNERS)
def test_the_hosts_own_jar_is_downloaded(run, platform, release, cache):
    release.publish(FULL)
    body = release.publish(SMALL.format(platform))
    assert _jar(run(release.url, cache)) == SMALL.format(platform)
    assert (cache / SMALL.format(platform)).read_bytes() == body
    assert FULL not in release.asked


@pytest.mark.parametrize("run,platform", RUNNERS)
def test_a_release_without_platform_jars_gives_its_full_jar(run, platform, release, cache):
    body = release.publish(FULL)
    assert _jar(run(release.url, cache)) == FULL
    assert (cache / FULL).read_bytes() == body


@pytest.mark.parametrize("run,platform", RUNNERS)
def test_a_current_full_jar_in_the_cache_is_used(run, platform, release, cache):
    release.publish(SMALL.format(platform))
    (cache / FULL).write_bytes(release.publish(FULL))
    assert _jar(run(release.url, cache)) == FULL
    assert [n for n in release.asked if n.endswith(".jar")] == []


@pytest.mark.parametrize("run,platform", RUNNERS)
def test_a_github_error_is_not_read_as_a_missing_platform_jar(run, platform, release, cache):
    release.publish(FULL)
    release.publish(SMALL.format(platform))
    release.broken.add(SMALL.format(platform))
    assert "FAILED" in _jar(run(release.url, cache))
    assert FULL not in release.asked


@pytest.mark.skipif(sys.platform == "win32", reason="bash script")
@pytest.mark.parametrize("system,machine,platform", [
    ("Linux", "x86_64", "linux-x86_64"),
    ("Linux", "aarch64", "linux-aarch64"),
    ("Linux", "arm64", "linux-aarch64"),
    ("Darwin", "arm64", "osx-aarch64"),
])
def test_run_jar_sh_knows_each_hosts_platform(system, machine, platform, release, cache):
    release.publish(FULL)
    release.publish(SMALL.format(platform))
    assert _jar(_bash(release.url, cache, system, machine)) == SMALL.format(platform)
