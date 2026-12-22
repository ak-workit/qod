"""`qod tenant set-mcp-oauth` sends the switch and says what it revoked."""

import json

import httpx
import respx

from qod_cli.main import app

BASE = "http://localhost:20900"
SET = f"{BASE}/api/tenant/setMcpOAuth"


@respx.mock
def test_disable_sends_the_switch_and_counts_the_revoked_grants(runner):
    route = respx.post(SET).mock(
        return_value=httpx.Response(200, json={"tenant": "acme", "enabled": False, "revoked": 2})
    )
    result = runner.invoke(app, ["tenant", "set-mcp-oauth", "acme", "--disabled"])
    assert result.exit_code == 0, result.output
    assert json.loads(route.calls.last.request.content) == {"tenant": "acme", "enabled": False}
    assert "acme: chat clients can no longer sign in with OAuth; 2 grants revoked." in result.output
    # One line (decision 21); stdout only, as qod writes its profile line on stderr.
    assert result.stdout.splitlines() == ["acme: chat clients can no longer sign in with OAuth; 2 grants revoked."]


@respx.mock
def test_enable_says_no_grant_comes_back(runner):
    respx.post(SET).mock(
        return_value=httpx.Response(200, json={"tenant": "acme", "enabled": True, "revoked": 0})
    )
    result = runner.invoke(app, ["tenant", "set-mcp-oauth", "acme", "--enabled"])
    assert result.exit_code == 0, result.output
    assert "acme: the tenant allows chat clients to sign in with OAuth; no revoked grant comes back." in result.output


def test_the_switch_is_required(runner):
    result = runner.invoke(app, ["tenant", "set-mcp-oauth", "acme"])
    assert result.exit_code == 2, result.output
    assert "Missing option" in result.output


@respx.mock
def test_json_output_is_the_answer(runner):
    respx.post(SET).mock(
        return_value=httpx.Response(200, json={"tenant": "acme", "enabled": False, "revoked": 1})
    )
    result = runner.invoke(app, ["--json", "tenant", "set-mcp-oauth", "acme", "--disabled"])
    assert result.exit_code == 0, result.output
    # stdout only: the runner's output also holds the profile line qod writes on stderr.
    assert json.loads(result.stdout) == {"tenant": "acme", "enabled": False, "revoked": 1}
