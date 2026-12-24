"""`qod tenant set-access-decisions` sends the tenant and the mode."""

import json

import httpx
import pytest
import respx

from qod_cli.main import app

SET = "http://localhost:20900/api/tenant/setAccessDecisions"


@pytest.mark.parametrize("mode", ["on", "off", "default"])
@respx.mock
def test_sends_the_mode(runner, mode):
    route = respx.post(SET).mock(
        return_value=httpx.Response(200, json={"name": "acme", "accessDecisions": mode})
    )
    result = runner.invoke(app, ["tenant", "set-access-decisions", "acme", "--mode", mode])
    assert result.exit_code == 0, result.output
    assert json.loads(route.calls.last.request.content) == {"tenant": "acme", "mode": mode}


@respx.mock
def test_mode_is_required(runner):
    route = respx.post(SET)
    result = runner.invoke(app, ["tenant", "set-access-decisions", "acme"])
    assert result.exit_code != 0
    assert not route.called


@pytest.mark.parametrize("warning", ["nothing is recorded", None])
@respx.mock
def test_says_when_nothing_is_recorded(runner, warning):
    respx.post(SET).mock(
        return_value=httpx.Response(200, json={"name": "acme", "accessDecisionsWarning": warning})
    )
    result = runner.invoke(app, ["tenant", "set-access-decisions", "acme", "--mode", "on"])
    assert result.exit_code == 0, result.output
    assert ("warning: nothing is recorded" in result.stderr) == (warning is not None)
