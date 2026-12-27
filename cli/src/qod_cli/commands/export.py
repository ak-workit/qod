"""`qod export ...`: run one SELECT as yourself and write its whole result to one of your tenant's
export destinations (CSV or Parquet), then read, cancel or link it."""

from __future__ import annotations

import time
from pathlib import Path

import httpx
import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from ..output import _cell, render
from ..registry import covers
from ..rest import ApiError, RestClient
from ._run import call, print_error

app = typer.Typer(
    help="Query exports: one SELECT run as you, with your grants, masks and row policies, its whole "
    "result written as one file to a destination your tenant's admins set up."
)

_ID = typer.Argument(..., metavar="ID", help="The export's id (exp-...).")

# Seconds between two reads of a running export.
POLL_EVERY = 2

# The ends that do not say whether the file was published.
_FILE_MAY_BE_THERE = ("publish_unknown", "replica_lost")

# Nothing was sent: no connection, or an address no request can go to.
_NEVER_SENT = (httpx.ConnectError, httpx.ConnectTimeout, httpx.ProxyError, httpx.UnsupportedProtocol)

_MAY_HAVE_STARTED = (
    "no answer came from the manager, so the export may be running: see `qod export list` before "
    "you start it again"
)

_SCANNED = ["id", "status", "destination", "format", "rows", "bytes", "createdAt", "errorCode"]


def print_fields(data: dict) -> None:
    """One `name value` line per field that has a value, whole: `render`'s table cuts a value to
    the terminal's width, and a location cut there is of no use."""
    shown = {name: _cell(value) for name, value in data.items() if value is not None}
    width = max(map(len, shown), default=0)
    for name, value in shown.items():
        first, *rest = value.splitlines() or [""]
        print(f"{name:<{width}}  {first}".rstrip())
        for line in rest:
            print(f"{'':<{width}}  {line}".rstrip())


def print_rows(rows: list[dict], columns: list[str]) -> None:
    """`rows` as a table of `columns` alone, no value cut: a terminal narrower than a row wraps it,
    so that an id or a name can always be copied."""
    if not rows:
        return
    table = Table(box=None, pad_edge=False, header_style="bold")
    for column in columns:
        table.add_column(column, no_wrap=True)
    for row in rows:
        table.add_row(*(Text(_cell(row.get(column))) for column in columns))
    # A table takes the width it needs of the console's, and cuts its cells only past that.
    Console(soft_wrap=True, width=100_000).print(table)


def _job(answer: dict) -> dict:
    return answer.get("job", answer)


def _show(ctx: typer.Context, answer: dict) -> None:
    """The export on stdout; on stderr, where its file may be when its end does not say."""
    if ctx.obj.json_output:
        render(answer, True)
    else:
        print_fields(_job(answer))
    job = _job(answer)
    if job.get("errorCode") in _FILE_MAY_BE_THERE:
        typer.echo(
            f"the file may be at {job.get('location')}: check there before exporting again", err=True
        )


def _statement(sql: str | None, file: Path | None) -> str:
    if (sql is None) == (file is None):
        raise typer.BadParameter("give the SELECT once: as SQL or with --file")
    if file is None:
        statement = sql
    else:
        try:
            # utf-8-sig: the byte order mark some editors write is no part of the statement.
            statement = file.read_text(encoding="utf-8-sig").strip()
        except UnicodeDecodeError:
            raise typer.BadParameter(f"{file} is not UTF-8 text", param_hint="--file") from None
    if not statement.strip():
        raise typer.BadParameter("the statement is blank")
    return statement


def _may_have_started(exc: ApiError) -> bool:
    """Whether a start that failed as `exc` may have reached the manager and started the export."""
    if exc.status == 0:
        return not isinstance(exc.__context__, _NEVER_SENT)
    # The manager's own 503 names why nothing started. A proxy's names nothing, and like any other
    # 5xx it can come after the manager took the request.
    return exc.status >= 500 and (exc.status != 503 or exc.error == "error")


@app.command("start")
@covers(
    "POST",
    "/api/export/start",
    {
        "database": "DATABASE",
        "sql": "SQL or --file",
        "destination": "--destination",
        "format": "--format",
        "spreadsheet": "--spreadsheet",
        "pool": "--pool",
    },
)
def start(
    ctx: typer.Context,
    database: str = typer.Argument(
        ..., metavar="DATABASE", help="Database (tenant-db) to query, by its full name: <tenant>_<name>."
    ),
    sql: str = typer.Argument(None, metavar="SQL", help="One SELECT; or give it with --file."),
    file: Path = typer.Option(
        None, "--file", exists=True, dir_okay=False, help="Read the SELECT from this file (UTF-8)."
    ),
    destination: str = typer.Option(
        ..., "--destination", "-d", help="The destination's name (from `qod export destinations`)."
    ),
    fmt: str = typer.Option("csv", "--format", help="csv or parquet."),
    spreadsheet: bool = typer.Option(
        False,
        "--spreadsheet",
        help="CSV only: write the file so that a spreadsheet opens every text cell as text and runs "
        "no formula.",
    ),
    pool: str = typer.Option(
        None, "--pool", help="One of the database's pools; without it the manager picks one."
    ),
    wait: bool = typer.Option(
        False, "--wait", help="Wait for the export's end: exit 0 when it succeeded, 1 when it did not."
    ),
    wait_timeout: int = typer.Option(
        3600, "--wait-timeout", min=1, help="Seconds --wait waits at most; past it the export goes on."
    ),
):
    """Start an export. It runs in the background, one at a time for each user: read how it ended with
    `qod export get`, or wait for it with --wait."""
    body = {
        "database": database,
        "sql": _statement(sql, file),
        "destination": destination,
        "format": fmt,
        "spreadsheet": spreadsheet,
    }
    if pool is not None:
        body["pool"] = pool
    client = RestClient(ctx.obj.settings)
    # Sent once, whatever happens: a second start could run the statement twice.
    try:
        answer = client.request("POST", "/api/export/start", body=body)
    except ApiError as exc:
        print_error(exc)
        if _may_have_started(exc):
            typer.echo(_MAY_HAVE_STARTED, err=True)
        raise typer.Exit(1)
    except KeyboardInterrupt:
        typer.echo(_MAY_HAVE_STARTED, err=True)
        raise typer.Exit(130)
    if wait:
        _wait(ctx, client, answer, wait_timeout)
    else:
        _show(ctx, answer)


def _wait(ctx: typer.Context, client: RestClient, answer: dict, seconds: int) -> None:
    """Reads the export until it ended, for at most `seconds`. However the wait ends, stdout holds
    the export as last read, once, and stderr its id, said first."""
    export_id = _job(answer)["id"]
    read, cancel = f"`qod export get {export_id}`", f"`qod export cancel {export_id}`"
    typer.echo(f"export {export_id} started; waiting for its end", err=True)
    deadline = time.monotonic() + seconds
    failed: ApiError | None = None
    code, why = 1, ""
    try:
        while _job(answer)["status"] == "running":
            left = deadline - time.monotonic()
            if left <= 0:
                why = (
                    f"export {export_id} is still running after {seconds} s"
                    if failed is None
                    else f"export {export_id} was running when last read, and cannot be read now"
                )
                why += f": read it with {read}, or cancel it with {cancel}"
                break
            time.sleep(min(POLL_EVERY, left))
            try:
                answer = client.request(
                    "POST",
                    "/api/export/get",
                    body={"id": export_id},
                    timeout=max(1, min(30, deadline - time.monotonic())),
                )
                failed = None
            except ApiError as exc:
                # No answer, a busy proxy or a manager that restarts: read again. Any other refusal
                # stands whatever the wait.
                if exc.status not in (0, 429) and exc.status < 500:
                    print_error(exc)
                    why = f"no longer waiting; export {export_id} may still be running: read it with {read}"
                    break
                if failed is None:
                    typer.echo(f"warning: cannot read the export now ({exc}); trying again", err=True)
                failed = exc
        else:
            code = 0 if _job(answer)["status"] == "succeeded" else 1
    except KeyboardInterrupt:
        code = 130
        why = f"no longer waiting; export {export_id} goes on: read it with {read}, or cancel it with {cancel}"
    _show(ctx, answer)
    if why:
        typer.echo(why, err=True)
    raise typer.Exit(code)


@app.command("get")
@covers("POST", "/api/export/get", {"id": "ID"})
def get(ctx: typer.Context, export_id: str = _ID):
    """One export, your own or one of a tenant you administer: its status, location, rows, bytes,
    whole statement, and why it did not succeed."""
    _show(ctx, call(ctx, "POST", "/api/export/get", body={"id": export_id}, quiet=True))


@app.command("list")
@covers("POST", "/api/export/list", {"tenant": "--tenant", "limit": "--limit"})
def list_exports(
    ctx: typer.Context,
    tenant: str = typer.Option(
        None, "--tenant", help="Every user's exports of this tenant, one you administer."
    ),
    limit: int = typer.Option(50, "--limit", help="At most this many, from 1 to 200."),
):
    """Your exports, newest first. `qod export get` has an export's whole statement and the text of
    its error, which a listing leaves out beside a long statement."""
    body: dict = {"limit": limit}
    if tenant is not None:
        body["tenant"] = tenant
    answer = call(ctx, "POST", "/api/export/list", body=body, quiet=True)
    if ctx.obj.json_output:
        render(answer, True)
        return
    print_rows(answer["exports"], _SCANNED if tenant is None else [*_SCANNED, "user"])
    if not answer["enabled"]:
        typer.echo("exports are off on this manager: none can be started", err=True)


@app.command("cancel")
@covers("POST", "/api/export/cancel", {"id": "ID"})
def cancel(ctx: typer.Context, export_id: str = _ID):
    """Cancel your own running export. It may still run for a few seconds: one cancelled in time
    publishes nothing; one already completing ends succeeded, with its file."""
    _show(ctx, call(ctx, "POST", "/api/export/cancel", body={"id": export_id}, quiet=True))


@app.command("link")
@covers("POST", "/api/export/link", {"id": "ID"})
def link(ctx: typer.Context, export_id: str = _ID):
    """A download link to the file of your own export that succeeded. Anyone holding it downloads the
    file until it expires, so treat it as a password."""
    answer = call(ctx, "POST", "/api/export/link", body={"id": export_id}, quiet=True)
    if ctx.obj.json_output:
        render(answer, True)
        return
    print(answer["url"])
    typer.echo(f"anyone holding this link downloads the file until {answer['expiresAt']}", err=True)


@app.command("destinations")
@covers("POST", "/api/export/destinations")
def destinations(ctx: typer.Context):
    """Your tenant's export destinations: the names `qod export start` takes."""
    answer = call(ctx, "POST", "/api/export/destinations", body={}, quiet=True)
    if ctx.obj.json_output:
        render(answer, True)
        return
    print_rows(answer["destinations"], ["name", "location", "maxBytes", "linkSeconds"])
