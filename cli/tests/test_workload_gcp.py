"""The gcp signer, with a fake google.oauth2.id_token: no Google SDK or credentials needed."""

import json
import sys
import types

import httpx
import pytest
import respx

from qod_cli import workload
from qod_cli.main import app

TOKEN = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMTIyMzMifQ.c2lnbmF0dXJl"


class DefaultCredentialsError(Exception):
    pass


@pytest.fixture
def fake_google(monkeypatch):
    """Stands for google-auth: fetch_id_token records its audience and answers TOKEN, or raises
    what `state["error"]` holds."""
    state = {"audiences": [], "error": None, "token": TOKEN}

    def fetch_id_token(request, audience):
        state["audiences"].append(audience)
        if state["error"] is not None:
            raise state["error"]
        return state["token"]

    class Request:
        pass

    google = types.ModuleType("google")
    oauth2 = types.ModuleType("google.oauth2")
    id_token = types.ModuleType("google.oauth2.id_token")
    id_token.fetch_id_token = fetch_id_token
    auth = types.ModuleType("google.auth")
    exceptions = types.ModuleType("google.auth.exceptions")
    exceptions.DefaultCredentialsError = DefaultCredentialsError
    transport = types.ModuleType("google.auth.transport")
    requests_mod = types.ModuleType("google.auth.transport.requests")
    requests_mod.Request = Request
    google.oauth2, oauth2.id_token = oauth2, id_token
    google.auth, auth.exceptions, auth.transport, transport.requests = auth, exceptions, transport, requests_mod
    for name, module in {
        "google": google,
        "google.oauth2": oauth2,
        "google.oauth2.id_token": id_token,
        "google.auth": auth,
        "google.auth.exceptions": exceptions,
        "google.auth.transport": transport,
        "google.auth.transport.requests": requests_mod,
    }.items():
        monkeypatch.setitem(sys.modules, name, module)
    return state


def test_gcp_proof_asks_for_the_audience(fake_google):
    header = workload.authorization("gcp", audience="warehouse.example.com")
    assert header == "Bearer " + workload.PREFIX + "jwt_" + TOKEN
    assert fake_google["audiences"] == ["warehouse.example.com"]


def test_a_given_credential_is_refreshed_and_its_token_used(fake_google):
    class Credential:
        token = None
        refreshed = 0

        def refresh(self, request):
            self.refreshed += 1
            self.token = TOKEN

    credential = Credential()
    assert workload.gcp_proof(audience="wh", credential=credential) == workload.PREFIX + "jwt_" + TOKEN
    assert credential.refreshed == 1
    assert fake_google["audiences"] == []


def test_a_user_login_is_refused_with_the_ways_that_work_and_no_sdk_text(fake_google):
    fake_google["error"] = DefaultCredentialsError("/home/u/.config/gcloud/adc.json secret-ish detail")
    with pytest.raises(RuntimeError) as info:
        workload.authorization("gcp", audience="wh")
    assert "service account" in str(info.value)
    assert "GOOGLE_APPLICATION_CREDENTIALS" in str(info.value)
    for text in (str(info.value), repr(info.value)):
        assert "secret-ish" not in text
        assert "adc.json" not in text
    assert info.value.__cause__ is None


def test_a_token_too_long_for_a_proof_is_refused_without_quoting_it(fake_google):
    fake_google["token"] = "a." + "b" * workload.MAX_JWT_PROOF_CHARS + ".c"
    with pytest.raises(ValueError) as info:
        workload.authorization("gcp", audience="wh")
    assert fake_google["token"] not in str(info.value)
    assert "16384" in str(info.value)


def test_a_missing_extra_names_it(monkeypatch):
    monkeypatch.setitem(sys.modules, "google.oauth2.id_token", None)
    with pytest.raises(RuntimeError, match=r"qod\[gcp\]"):
        workload.authorization("gcp", audience="wh")


def test_gcp_defaults_to_the_edge_host():
    assert workload.audience_for("gcp", "", "flight.example.com") == "flight.example.com"
    assert workload.audience_for("gcp", "wh.example.com", "flight.example.com") == "wh.example.com"


@respx.mock
def test_check_signs_a_gcp_proof_and_never_prints_it(runner, fake_google):
    route = respx.post("http://localhost:20900/api/tenant/workload/check").mock(
        return_value=httpx.Response(200, json={"ok": True})
    )
    result = runner.invoke(
        app, ["--json", "tenant", "workload", "check", "acme", "--workload", "gcp", "--audience", "wh"]
    )
    assert result.exit_code == 0, result.output
    assert json.loads(route.calls.last.request.content) == {
        "tenant": "acme",
        "proof": "Bearer " + workload.PREFIX + "jwt_" + TOKEN,
    }
    assert TOKEN not in result.output


def test_sql_signs_in_with_a_gcp_proof_for_the_edge_host(runner, fake_google, monkeypatch):
    flight_sql = pytest.importorskip("adbc_driver_flightsql.dbapi")
    from adbc_driver_flightsql import DatabaseOptions

    sent = {}

    def connect(*, uri, db_kwargs, autocommit):
        sent.update(db_kwargs)
        raise RuntimeError("edge refused the connection")

    monkeypatch.setattr(flight_sql, "connect", connect)
    monkeypatch.delenv("QOD_WORKLOAD_AUDIENCE", raising=False)
    monkeypatch.setenv("QOD_HOST", "flight.example.com")
    args = ["sql", "--workload", "gcp", "--tenant", "acme", "--pool", "bi", "SELECT 1"]
    result = runner.invoke(app, args)
    assert result.exit_code == 1
    assert "edge refused the connection" in result.output
    assert sent[DatabaseOptions.AUTHORIZATION_HEADER.value] == "Bearer " + workload.PREFIX + "jwt_" + TOKEN
    assert fake_google["audiences"] == ["flight.example.com"]
    assert TOKEN not in result.output
