from __future__ import annotations

from typing import Any

import httpx
import typer

from ..fix_actions import action_lines
from ..output import render, visible_lines
from ..rest import ApiError, RestClient

# Nothing was sent: no connection, or an address no request can go to.
_NEVER_SENT = (httpx.ConnectError, httpx.ConnectTimeout, httpx.ProxyError, httpx.UnsupportedProtocol)


def print_error(exc: ApiError) -> None:
    """The error and the manager's suggested fixes, on stderr. Either can quote another user's text."""
    fixes = action_lines(exc.actions, (exc.details or {}).get("server"))
    for line in visible_lines("\n".join([f"error: {exc}", *fixes])):
        typer.echo(line, err=True)


def call(
    ctx: typer.Context,
    method: str,
    path: str,
    params: dict | None = None,
    body: Any | None = None,
    text: bool = False,
    quiet: bool = False,
    timeout: Any = None,
) -> Any:
    # Passed on only when set: tests stub `request` with a fixed signature.
    extra = {} if timeout is None else {"timeout": timeout}
    try:
        data = RestClient(ctx.obj.settings).request(
            method, path, params=params, body=body, text=text, **extra
        )
    except ApiError as exc:
        print_error(exc)
        raise typer.Exit(1)
    if not quiet:
        render(data, ctx.obj.json_output)
    return data


def _may_be_done(exc: ApiError) -> bool:
    """Whether a write that failed as `exc` may have reached the manager and been done."""
    if exc.status == 0:
        return not isinstance(exc.__context__, _NEVER_SENT)
    # The manager's own 503 says that nothing was done, but for the one of a control plane that did
    # not answer: the write's commit may have landed. A proxy's names nothing, and like any other 5xx
    # it can come after the manager took the request.
    return exc.status >= 500 and (exc.status != 503 or exc.error in ("error", "store_unavailable"))


def call_once(ctx: typer.Context, path: str, body: dict, unknown: str, timeout: Any = None) -> Any:
    """POSTs a write once and answers the JSON object the manager answered. When its answer is lost,
    or Ctrl-C ends the wait for it, the last line of stderr is `unknown`: what may be done, where to
    look."""
    extra = {} if timeout is None else {"timeout": timeout}
    try:
        answer = RestClient(ctx.obj.settings).request("POST", path, body=body, **extra)
        if not isinstance(answer, dict):
            raise ApiError(
                0,
                "not_json",
                f"{ctx.obj.settings.manager_url} answered, but with no JSON object: something else than "
                "the manager may answer there",
            )
        return answer
    except ApiError as exc:
        print_error(exc)
        if _may_be_done(exc):
            typer.echo(unknown, err=True)
        raise typer.Exit(1)
    except KeyboardInterrupt:
        typer.echo(unknown, err=True)
        raise typer.Exit(130)


def warn_init_sql(data: Any) -> None:
    """Says on stderr that the manager could not check a tenant admin's initSql (no local qod-node):
    the nodes still run only its allowlisted statements. A refused one is the call's own error."""
    if isinstance(data, dict):
        warning = data.get("initSqlWarning") or (data.get("db") or {}).get("initSqlWarning")
        if warning:
            typer.echo(f"warning: {warning}", err=True)


def kv_pairs(values: list[str] | None) -> dict:
    out: dict = {}
    for item in values or []:
        if "=" not in item:
            raise typer.BadParameter(f"expected KEY=VALUE, got {item!r}")
        key, _, value = item.partition("=")
        out[key] = value
    return out
