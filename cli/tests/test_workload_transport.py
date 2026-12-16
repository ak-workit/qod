"""Where a workload proof may be sent: over HTTPS, or in the clear to this host only. No provider
SDK is needed, so this runs where the aws extra is not installed (CI installs `dev` alone)."""

import pytest

from qod_cli import workload


@pytest.mark.parametrize(
    "url",
    [
        "https://manager.example.com",
        "HTTPS://manager.example.com:8443/qod",
        "http://localhost:20900",
        "http://LOCALHOST:20900",
        "http://127.0.0.1:20900",
        "http://127.8.9.10",
        "http://[::1]:20900",
    ],
)
def test_a_proof_may_go_over_https_or_to_this_host(url):
    assert workload.may_carry_proofs(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://manager.example.com:20900",
        "http://10.0.0.5:20900",
        "http://0.0.0.0:20900",
        "http://localhost.:20900",
        "http://localhost.example.com",
        "http://127.0.0.1.example.com",
        "http://[::ffff:10.0.0.5]",
        "ftp://localhost",
        "https://",
        "localhost:20900",
        "http://[::1",
        "",
    ],
)
def test_a_proof_never_goes_in_the_clear_off_this_host(url):
    assert not workload.may_carry_proofs(url)
