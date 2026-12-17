"""The Azure signer, with a fake azure.identity: no Azure SDK or credentials needed."""

import json
import sys
import types

import httpx
import pytest
import respx

from qod_cli import workload
from qod_cli.main import app

TOKEN = "eyJhbGciOiJSUzI1NiJ9.eyJvaWQiOiJ4In0.c2lnbmF0dXJl"


class _Token:
    def __init__(self, token):
        self.token = token
        self.expires_on = 0


class FakeCredential:
    """Stands for DefaultAzureCredential: records the scopes asked for."""

    instances: list = []

    def __init__(self, token=TOKEN):
        self.scopes = []
        self.closed = False
        self._token = token
        FakeCredential.instances.append(self)

    def get_token(self, *scopes):
        self.scopes.extend(scopes)
        return _Token(self._token)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.closed = True
        return False


@pytest.fixture
def fake_identity(monkeypatch):
    FakeCredential.instances = []
    module = types.ModuleType("azure.identity")
    module.DefaultAzureCredential = FakeCredential
    package = types.ModuleType("azure")
    package.identity = module
    monkeypatch.setitem(sys.modules, "azure", package)
    monkeypatch.setitem(sys.modules, "azure.identity", module)
    return module


def test_azure_proof_asks_for_the_audiences_default_scope(fake_identity):
    header = workload.authorization("azure", audience="api://warehouse.example.com")
    assert header == "Bearer " + workload.PREFIX + "jwt_" + TOKEN
    (credential,) = FakeCredential.instances
    assert credential.scopes == ["api://warehouse.example.com/.default"]
    assert credential.closed


def test_a_given_credential_is_used_and_left_open():
    credential = FakeCredential()
    proof = workload.azure_proof(audience="8f9e0d1c-2b3a-4c5d-9e8f-7a6b5c4d3e2f", credential=credential)
    assert proof == workload.PREFIX + "jwt_" + TOKEN
    assert credential.scopes == ["8f9e0d1c-2b3a-4c5d-9e8f-7a6b5c4d3e2f/.default"]
    assert not credential.closed


def test_a_token_too_long_for_a_proof_is_refused_without_quoting_it():
    long_token = "a." + "b" * workload.MAX_JWT_PROOF_CHARS + ".c"
    with pytest.raises(ValueError) as info:
        workload.azure_proof(audience="api://x", credential=FakeCredential(long_token))
    assert long_token not in str(info.value)
    assert "16384" in str(info.value)


def test_a_proof_of_exactly_the_limit_is_accepted_and_one_more_character_is_refused():
    # The limit counts the prefix too: the server reads at most 16384 characters, prefix included.
    room = workload.MAX_JWT_PROOF_CHARS - len(workload.PREFIX + "jwt_")
    fits = "a." + "b" * (room - 4) + ".c"
    assert len(fits) == room
    proof = workload.azure_proof(audience="api://x", credential=FakeCredential(fits))
    assert len(proof) == workload.MAX_JWT_PROOF_CHARS
    assert proof == workload.PREFIX + "jwt_" + fits
    too_long = "a." + "b" * (room - 3) + ".c"
    with pytest.raises(ValueError) as info:
        workload.azure_proof(audience="api://x", credential=FakeCredential(too_long))
    assert too_long not in str(info.value)
    assert "the proof would be longer than the 16384 characters" in str(info.value)


def test_a_missing_extra_names_it(monkeypatch):
    monkeypatch.setitem(sys.modules, "azure.identity", None)
    with pytest.raises(RuntimeError, match=r"qod\[azure\]"):
        workload.authorization("azure", audience="api://x")


def test_azure_needs_an_audience_and_aws_defaults_to_the_edge_host():
    assert workload.audience_for("aws", "", "flight.example.com") == "flight.example.com"
    assert workload.audience_for("aws", "wh.example.com", "flight.example.com") == "wh.example.com"
    assert workload.audience_for("azure", "api://wh", "flight.example.com") == "api://wh"
    with pytest.raises(ValueError, match="QOD_WORKLOAD_AUDIENCE"):
        workload.audience_for("azure", "", "flight.example.com")


@respx.mock
def test_check_signs_an_azure_proof_and_never_prints_it(runner, fake_identity):
    # The console tells an Azure workload's owner to run exactly this command.
    route = respx.post("http://localhost:20900/api/tenant/workload/check").mock(
        return_value=httpx.Response(200, json={"ok": True})
    )
    result = runner.invoke(
        app,
        ["--json", "tenant", "workload", "check", "acme", "--workload", "azure", "--audience", "api://wh"],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(route.calls.last.request.content) == {
        "tenant": "acme",
        "proof": "Bearer " + workload.PREFIX + "jwt_" + TOKEN,
    }
    assert FakeCredential.instances[0].scopes == ["api://wh/.default"]
    assert TOKEN not in result.output


def test_sql_signs_in_with_an_azure_proof(runner, fake_identity, monkeypatch):
    flight_sql = pytest.importorskip("adbc_driver_flightsql.dbapi")
    from adbc_driver_flightsql import DatabaseOptions

    sent = {}

    def connect(*, uri, db_kwargs, autocommit):
        sent.update(db_kwargs)
        raise RuntimeError("edge refused the connection")

    monkeypatch.setattr(flight_sql, "connect", connect)
    monkeypatch.setenv("QOD_WORKLOAD_AUDIENCE", "api://wh")
    args = ["sql", "--workload", "azure", "--tenant", "acme", "--pool", "bi", "SELECT 1"]
    result = runner.invoke(app, args)
    assert result.exit_code == 1
    assert "edge refused the connection" in result.output
    assert sent[DatabaseOptions.AUTHORIZATION_HEADER.value] == "Bearer " + workload.PREFIX + "jwt_" + TOKEN
    assert TOKEN not in result.output

    # Without an audience nothing is signed or sent: azure has no default.
    sent.clear()
    FakeCredential.instances = []
    monkeypatch.delenv("QOD_WORKLOAD_AUDIENCE")
    result = runner.invoke(app, args)
    assert result.exit_code == 1
    assert "QOD_WORKLOAD_AUDIENCE" in result.output
    assert not sent
    assert not FakeCredential.instances
