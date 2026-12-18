"""`qod auth pat replace`: a new token with the old one's settings, the old one revoked on request."""

import json
from datetime import datetime, timezone

import httpx
import respx

from qod_cli.main import app
from qod_cli.pat_replace import live_descendants, not_revocable, replacement_body

BASE = "http://localhost:20900"
NOW = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)

OLD = {
    "id": "pat-1",
    "name": "etl",
    "createdAt": "2026-12-10T12:00:00Z",
    "expiresAt": "2026-12-17T12:00:00Z",
    "revoked": False,
    "scope": {
        "roles": ["reader"],
        "databases": ["sales"],
        "pools": None,
        "tools": ["run_sql", "rest"],
        "verbCeiling": "RO",
        "dropAdmin": True,
        "stmtTimeoutMs": 5000,
        "maxRows": 100,
        "branchOnly": True,
    },
}

# OLD as the command sees it: still live by the real clock the command reads.
LIVE = dict(OLD, expiresAt="2099-12-17T12:00:00Z")


def test_body_copies_every_setting_and_the_lifetime():
    body = replacement_body(OLD, NOW, max_sec=None, expires_in=None, name=None)
    assert body["name"] == "etl"
    assert body["expiresAt"] == "2026-12-24T12:00:00Z"
    assert body["roles"] == ["reader"]
    assert body["databases"] == ["sales"]
    assert "pools" not in body
    assert body["tools"] == ["run_sql", "rest"]
    assert body["verbCeiling"] == "RO"
    assert body["dropAdmin"] is True
    assert body["stmtTimeoutMs"] == 5000
    assert body["maxRows"] == 100
    assert body["branchOnly"] is True


def test_lifetime_is_capped_at_the_maximum_and_takes_it_without_an_expiry():
    capped = replacement_body(OLD, NOW, max_sec=3 * 86400, expires_in=None, name=None)
    assert capped["expiresAt"] == "2026-12-20T12:00:00Z"
    endless = dict(OLD, expiresAt=None)
    assert replacement_body(endless, NOW, max_sec=86400, expires_in=None, name=None)["expiresAt"] == "2026-12-18T12:00:00Z"
    assert replacement_body(endless, NOW, max_sec=None, expires_in=None, name=None)["expiresAt"] is None


def test_flags_override_name_and_lifetime():
    body = replacement_body(OLD, NOW, max_sec=None, expires_in=3600, name="etl-2")
    assert body["name"] == "etl-2"
    assert body["expiresAt"] == "2026-12-17T13:00:00Z"


def test_a_zero_lifetime_expires_now_not_never():
    # An `if seconds` test would read 0 as "no lifetime" and make a token with no expiry, which widens.
    assert replacement_body(OLD, NOW, None, 0, None)["expiresAt"] == "2026-12-17T12:00:00Z"


@respx.mock
def test_replace_creates_and_revokes_on_request(runner):
    respx.post(f"{BASE}/api/auth/pat/list").mock(return_value=httpx.Response(200, json={"tokens": [LIVE]}))
    respx.get(f"{BASE}/api/auth/whoami").mock(
        return_value=httpx.Response(200, json={"username": "alice", "role": "user", "patMaxTtlSec": None})
    )
    create = respx.post(f"{BASE}/api/auth/pat/create").mock(
        return_value=httpx.Response(200, json={"id": "pat-2", "name": "etl", "token": "qod_pat_new", "expiresAt": "2026-12-24T12:00:00Z"})
    )
    revoke = respx.post(f"{BASE}/api/auth/pat/revoke").mock(
        return_value=httpx.Response(200, json={"killedStatements": 0})
    )
    result = runner.invoke(app, ["auth", "pat", "replace", "pat-1", "--revoke-old"])
    assert result.exit_code == 0, result.output
    assert json.loads(create.calls.last.request.content)["name"] == "etl"
    assert json.loads(revoke.calls.last.request.content) == {"id": "pat-1"}
    assert "qod_pat_new" in result.stdout
    assert "note: revoked pat-1" in result.stderr


@respx.mock
def test_replace_leaves_the_old_token_by_default(runner):
    respx.post(f"{BASE}/api/auth/pat/list").mock(return_value=httpx.Response(200, json={"tokens": [LIVE]}))
    respx.get(f"{BASE}/api/auth/whoami").mock(
        return_value=httpx.Response(200, json={"username": "alice", "role": "user"})
    )
    respx.post(f"{BASE}/api/auth/pat/create").mock(
        return_value=httpx.Response(200, json={"id": "pat-2", "name": "etl", "token": "qod_pat_new"})
    )
    revoke = respx.post(f"{BASE}/api/auth/pat/revoke")
    result = runner.invoke(app, ["auth", "pat", "replace", "pat-1"])
    assert result.exit_code == 0, result.output
    assert not revoke.called


@respx.mock
def test_replace_from_a_token_says_it_ends_with_that_token(runner, monkeypatch):
    monkeypatch.setenv("QOD_TOKEN", "qod_pat_signed_in")
    respx.post(f"{BASE}/api/auth/pat/list").mock(return_value=httpx.Response(200, json={"tokens": [OLD]}))
    respx.get(f"{BASE}/api/auth/whoami").mock(
        return_value=httpx.Response(200, json={"username": "alice", "role": "user"})
    )
    respx.post(f"{BASE}/api/auth/pat/create").mock(
        return_value=httpx.Response(200, json={"id": "pat-2", "name": "etl", "token": "qod_pat_new"})
    )
    result = runner.invoke(app, ["auth", "pat", "replace", "pat-1"])
    assert result.exit_code == 0, result.output
    assert "ends no later than the token you signed in with" in result.output


@respx.mock
def test_replace_of_an_unknown_id_fails(runner):
    respx.post(f"{BASE}/api/auth/pat/list").mock(return_value=httpx.Response(200, json={"tokens": []}))
    result = runner.invoke(app, ["auth", "pat", "replace", "pat-9"])
    assert result.exit_code != 0
    assert "pat-9" in result.output


@respx.mock
def test_replace_signed_in_with_a_token_says_to_sign_in(runner, monkeypatch):
    monkeypatch.setenv("QOD_TOKEN", "qod_pat_signed_in")
    respx.post(f"{BASE}/api/auth/pat/list").mock(return_value=httpx.Response(200, json={"tokens": []}))
    result = runner.invoke(app, ["auth", "pat", "replace", "pat-1"])
    assert result.exit_code != 0
    assert "you see only the tokens made from it" in result.output
    assert "qod login" in result.output


def _child(id_, parent, revoked=False, expires="2099-01-01T00:00:00Z"):
    return {"id": id_, "name": id_, "parentId": parent, "createdAt": "2026-12-11T12:00:00Z",
            "expiresAt": expires, "revoked": revoked, "scope": {}}


def test_live_descendants_walks_the_tree_and_skips_dead_tokens():
    tokens = [OLD, _child("c1", "pat-1"), _child("c2", "c1"), _child("c3", "pat-1", revoked=True),
              _child("c4", "pat-1", expires="2026-12-12T12:00:00Z"), _child("x", "other")]
    assert live_descendants("pat-1", tokens, NOW) == 2


@respx.mock
def test_revoke_old_names_the_tokens_it_also_revokes(runner):
    tokens = [LIVE, _child("c1", "pat-1"), _child("c2", "pat-1", revoked=True)]
    respx.post(f"{BASE}/api/auth/pat/list").mock(return_value=httpx.Response(200, json={"tokens": tokens}))
    respx.get(f"{BASE}/api/auth/whoami").mock(
        return_value=httpx.Response(200, json={"username": "alice", "role": "user"})
    )
    respx.post(f"{BASE}/api/auth/pat/create").mock(
        return_value=httpx.Response(200, json={"id": "pat-2", "name": "etl", "token": "qod_pat_new"})
    )
    respx.post(f"{BASE}/api/auth/pat/revoke").mock(return_value=httpx.Response(200, json={"killedStatements": 0}))
    result = runner.invoke(app, ["auth", "pat", "replace", "pat-1", "--revoke-old"])
    assert result.exit_code == 0, result.output
    assert "also revoked 1 live token made from pat-1" in result.output


def _replace_routes(killed=0, old=LIVE, revoke_status=200, made_from_it=()):
    tokens = [old, *made_from_it]
    respx.post(f"{BASE}/api/auth/pat/list").mock(return_value=httpx.Response(200, json={"tokens": tokens}))
    respx.get(f"{BASE}/api/auth/whoami").mock(
        return_value=httpx.Response(200, json={"username": "alice", "role": "user"})
    )
    respx.post(f"{BASE}/api/auth/pat/create").mock(
        return_value=httpx.Response(200, json={"id": "pat-2", "name": "etl", "token": "qod_pat_new"})
    )
    answer = (
        {"killedStatements": killed}
        if revoke_status == 200
        else {"error": "not_found", "message": "no such token"}
    )
    return respx.post(f"{BASE}/api/auth/pat/revoke").mock(
        return_value=httpx.Response(revoke_status, json=answer)
    )


@respx.mock
def test_json_with_revoke_old_prints_one_document(runner):
    # The new token's secret is shown once: a second document after it would break a strict parser
    # with the old token already revoked.
    revoke = _replace_routes()
    result = runner.invoke(app, ["--json", "auth", "pat", "replace", "pat-1", "--revoke-old"])
    assert result.exit_code == 0, result.output
    assert revoke.called
    assert json.loads(result.stdout)["token"] == "qod_pat_new"


@respx.mock
def test_revoke_old_names_the_statements_it_stopped(runner):
    _replace_routes(killed=2)
    result = runner.invoke(app, ["--json", "auth", "pat", "replace", "pat-1", "--revoke-old"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["token"] == "qod_pat_new"
    assert "note: 2 running statements of the revoked tokens were stopped" in result.stderr


@respx.mock
def test_revoke_old_names_one_stopped_statement_in_the_singular(runner):
    _replace_routes(killed=1)
    result = runner.invoke(app, ["auth", "pat", "replace", "pat-1", "--revoke-old"])
    assert result.exit_code == 0, result.output
    assert "note: 1 running statement of the revoked tokens was stopped" in result.stderr


@respx.mock
def test_revoke_old_says_nothing_of_statements_when_none_ran(runner):
    _replace_routes(killed=0)
    result = runner.invoke(app, ["auth", "pat", "replace", "pat-1", "--revoke-old"])
    assert result.exit_code == 0, result.output
    assert "running statement" not in result.output


@respx.mock
def test_a_non_positive_lifetime_is_refused_before_any_request(runner):
    # 0 means "no maximum" to `set-pat-max-ttl`, never "no expiry" here: refused, nothing sent.
    _replace_routes()
    for value in ("0", "0d", "0s"):
        result = runner.invoke(app, ["auth", "pat", "replace", "pat-1", "--expires-in", value])
        assert result.exit_code == 1, result.output
        assert "--expires-in must be a positive duration" in result.stderr
    assert not any(route.called for route in respx.routes)


def test_not_revocable_follows_the_console():
    # Revoke is offered on a live token and on one a maximum stopped; never on a revoked one, nor
    # on one its own expiry ended.
    past = "2026-12-01T00:00:00Z"
    assert not_revocable(LIVE, NOW) is None
    assert not_revocable(dict(LIVE, expiresAt=None), NOW) is None
    assert not_revocable(dict(LIVE, expiresAt=past, limitedBy="tenant"), NOW) is None
    assert not_revocable(dict(LIVE, revoked=True), NOW) == "is already revoked"
    assert not_revocable(dict(LIVE, expiresAt=past), NOW) == "has already expired"
    assert not_revocable(dict(LIVE, expiresAt=past, limitedBy="token"), NOW) == "has already expired"


@respx.mock
def test_revoke_old_on_a_revoked_token_creates_and_says_nothing_is_left(runner):
    # pat/revoke answers 404 for a token already revoked: sent, it would exit 1 after the new
    # token is made, and a script reading exit 1 as "nothing happened" would mint another.
    revoke = _replace_routes(old=dict(LIVE, revoked=True))
    result = runner.invoke(app, ["--json", "auth", "pat", "replace", "pat-1", "--revoke-old"])
    assert result.exit_code == 0, result.output
    assert not revoke.called
    assert json.loads(result.stdout)["token"] == "qod_pat_new"
    assert "note: pat-1 is already revoked; nothing more to revoke" in result.stderr
    assert "note: revoked" not in result.stderr


@respx.mock
def test_revoke_old_on_an_expired_token_creates_and_says_nothing_is_left(runner):
    revoke = _replace_routes(old=dict(LIVE, expiresAt="2026-12-01T00:00:00Z"))
    result = runner.invoke(app, ["auth", "pat", "replace", "pat-1", "--revoke-old"])
    assert result.exit_code == 0, result.output
    assert not revoke.called
    assert "note: pat-1 has already expired; nothing more to revoke" in result.stderr


@respx.mock
def test_revoke_old_revokes_a_token_a_maximum_stopped(runner):
    # A raised maximum would bring it back; revoking makes the stop final.
    revoke = _replace_routes(old=dict(LIVE, expiresAt="2026-12-01T00:00:00Z", limitedBy="tenant"))
    result = runner.invoke(app, ["auth", "pat", "replace", "pat-1", "--revoke-old"])
    assert result.exit_code == 0, result.output
    assert revoke.called
    assert "note: revoked pat-1" in result.stderr


@respx.mock
def test_a_refused_revoke_fails_after_the_new_token_is_shown(runner):
    # A live child: had the revoke gone through, an "also revoked" note would name it.
    _replace_routes(revoke_status=404, made_from_it=[_child("c1", "pat-1")])
    result = runner.invoke(app, ["--json", "auth", "pat", "replace", "pat-1", "--revoke-old"])
    assert result.exit_code == 1, result.output
    assert "error:" in result.stderr
    assert json.loads(result.stdout) == {"id": "pat-2", "name": "etl", "token": "qod_pat_new"}
    assert "also revoked" not in result.stderr
    assert "note: revoked" not in result.stderr
