"""`qod tenant set-pat-max-ttl` and the user flags send seconds; the answer says what stops."""

import json

import httpx
import respx

from qod_cli.main import app

BASE = "http://localhost:20900"
SET = f"{BASE}/api/tenant/setPatMaxTtl"


def _flat(output: str) -> str:
    """The output on one line: typer draws an error in a box wrapped at the terminal's width."""
    return " ".join(output.replace("\u2502", " ").split())


@respx.mock
def test_set_sends_seconds(runner):
    route = respx.post(SET).mock(
        return_value=httpx.Response(200, json={"tenant": "acme", "stops": 2, "stopsCaller": False})
    )
    result = runner.invoke(app, ["tenant", "set-pat-max-ttl", "acme", "7d"])
    assert result.exit_code == 0, result.output
    assert json.loads(route.calls.last.request.content) == {"tenant": "acme", "maxTtlSec": 604800, "dryRun": False}
    assert "7d" in result.output
    assert "2 tokens" in result.output


@respx.mock
def test_dry_run_says_what_it_would_stop(runner):
    route = respx.post(SET).mock(
        return_value=httpx.Response(200, json={"tenant": "acme", "stops": 3, "stopsCaller": True})
    )
    result = runner.invoke(app, ["tenant", "set-pat-max-ttl", "acme", "7d", "--dry-run"])
    assert result.exit_code == 0, result.output
    assert json.loads(route.calls.last.request.content)["dryRun"] is True
    assert "would stop 3 tokens" in result.output
    assert "including the one you are using" in result.output


@respx.mock
def test_clear_sends_zero(runner):
    route = respx.post(SET).mock(
        return_value=httpx.Response(200, json={"tenant": "acme", "stops": 0, "stopsCaller": False})
    )
    result = runner.invoke(app, ["tenant", "set-pat-max-ttl", "acme", "--clear"])
    assert result.exit_code == 0, result.output
    assert json.loads(route.calls.last.request.content)["maxTtlSec"] == 0
    assert "no tenant limit" in result.output


def test_clear_and_a_duration_are_refused_together(runner):
    result = runner.invoke(app, ["tenant", "set-pat-max-ttl", "acme", "7d", "--clear"])
    assert result.exit_code != 0
    assert "exactly one of" in result.output
    result = runner.invoke(app, ["tenant", "set-pat-max-ttl", "acme"])
    assert result.exit_code != 0
    assert "exactly one of" in result.output


@respx.mock
def test_json_output_prints_the_answer(runner):
    answer = {"tenant": "acme", "stops": 1, "stopsCaller": False}
    respx.post(SET).mock(return_value=httpx.Response(200, json=answer))
    result = runner.invoke(app, ["--json", "tenant", "set-pat-max-ttl", "acme", "12h"])
    assert result.exit_code == 0, result.output
    # stdout only: the runner's output also holds the profile line qod writes on stderr.
    assert json.loads(result.stdout) == answer


def test_a_bad_duration_is_refused_before_any_call(runner):
    # No respx route: a call would fail the test with a connection error.
    result = runner.invoke(app, ["tenant", "set-pat-max-ttl", "acme", "1w"])
    assert result.exit_code != 0
    assert "90d" in result.output
    result = runner.invoke(app, ["tenant", "set-pat-max-ttl", "acme", "30m"])
    assert result.exit_code != 0
    assert "at least 3600 seconds (1h)" in _flat(result.output)


@respx.mock
def test_user_create_sends_seconds(runner):
    route = respx.post(f"{BASE}/api/user/create").mock(return_value=httpx.Response(200, json={"id": "u-1"}))
    result = runner.invoke(
        app,
        ["user", "create", "--tenant", "acme", "--username", "svc", "--password", "pw-pw-pw-pw", "--pat-max-ttl", "90d"],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(route.calls.last.request.content)["patMaxTtlSec"] == 7776000


@respx.mock
def test_user_update_sets_and_clears(runner):
    route = respx.post(f"{BASE}/api/user/update").mock(return_value=httpx.Response(200, json={"id": "u-1"}))
    result = runner.invoke(app, ["user", "update", "u-1", "--pat-max-ttl", "30d"])
    assert result.exit_code == 0, result.output
    assert json.loads(route.calls.last.request.content) == {"id": "u-1", "patMaxTtlSec": 2592000}
    result = runner.invoke(app, ["user", "update", "u-1", "--clear-pat-max-ttl"])
    assert result.exit_code == 0, result.output
    assert json.loads(route.calls.last.request.content) == {"id": "u-1", "patMaxTtlSec": 0}


def test_user_update_refuses_both_flags(runner):
    result = runner.invoke(app, ["user", "update", "u-1", "--pat-max-ttl", "30d", "--clear-pat-max-ttl"])
    assert result.exit_code != 0


def test_user_flags_hold_the_minimum(runner):
    result = runner.invoke(app, ["user", "update", "u-1", "--pat-max-ttl", "10m"])
    assert result.exit_code != 0
    assert "at least 3600 seconds (1h)" in _flat(result.output)
