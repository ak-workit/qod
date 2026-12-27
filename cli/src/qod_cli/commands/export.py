"""`qod export ...`: run one SELECT as yourself and write its whole result to one of your tenant's
export destinations (CSV or Parquet), then read, cancel or link it."""

from __future__ import annotations

import time
from pathlib import Path

import typer

from ..output import print_fields, print_rows, show, visible_lines
from ..registry import covers
from ..rest import ApiError, RestClient
from ._run import call, call_once, print_error

app = typer.Typer(
    help="Query exports: one SELECT run as you, with your grants, masks and row policies, its whole "
    "result written as one file to a destination your tenant's admins set up."
)

_ID = typer.Argument(..., metavar="ID", help="The export's id (exp-...).")

# Seconds between two reads of a running export.
POLL_EVERY = 2

# The ends that do not say whether the file was published.
_FILE_MAY_BE_THERE = ("publish_unknown", "replica_lost")

_MAY_HAVE_STARTED = (
    "the manager did not say whether the export started: see `qod export list` before you start it again"
)

_SCANNED = ["id", "status", "destination", "format", "rows", "bytes", "createdAt", "errorCode"]


def _job(answer: dict) -> dict:
    return answer.get("job", answer)


def _show(ctx: typer.Context, answer: dict, statement: bool = True) -> None:
    """The export on stdout, without its statement for a user who just gave it; on stderr, where its
    file may be when its end does not say."""
    job = _job(answer)
    left_out = () if statement else ("sql", "sqlTruncated")
    fields = {name: value for name, value in job.items() if name not in left_out}
    show(answer, ctx.obj.json_output, lambda _: print_fields(fields))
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
        None, "--pool", help="One of the database's pools; without it the manager picks one. Refused when "
        "the exports of the database run on another pool."
    ),
    wait: bool = typer.Option(
        False,
        "--wait",
        help="Wait for the export's end: exit 0 when it succeeded, 1 when it did not, or when the wait "
        "stopped before its end.",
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
    # Sent once, whatever happens: a second start could run the statement twice.
    answer = call_once(ctx, "/api/export/start", body, _MAY_HAVE_STARTED)
    if wait:
        _wait(ctx, answer, wait_timeout)
    else:
        _show(ctx, answer, statement=False)


def _wait(ctx: typer.Context, answer: dict, seconds: int) -> None:
    """Reads the export until it ended, for at most `seconds`. However the wait ends, stdout holds
    the export as last read, once, and stderr its id, said first."""
    export_id = _job(answer)["id"]
    read, cancel = f"`qod export get {export_id}`", f"`qod export cancel {export_id}`"
    typer.echo(f"export {export_id} started; waiting for its end", err=True)
    client = RestClient(ctx.obj.settings)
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
                    # After a 404 `qod export get` would answer the same one.
                    look = "look for it with `qod export list`" if exc.status == 404 else f"read it with {read}"
                    why = f"no longer waiting; export {export_id} may still be running: {look}"
                    break
                if failed is None:
                    warning = f"warning: cannot read the export now ({exc}); trying again"
                    for line in visible_lines(warning):
                        typer.echo(line, err=True)
                failed = exc
        else:
            code = 0 if _job(answer)["status"] == "succeeded" else 1
    except KeyboardInterrupt:
        code = 130
        why = f"no longer waiting; export {export_id} goes on: read it with {read}, or cancel it with {cancel}"
    _show(ctx, answer, statement=False)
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

    def for_people(answer: dict) -> None:
        print_rows(answer["exports"], _SCANNED if tenant is None else [*_SCANNED, "user"])
        if not answer["enabled"]:
            typer.echo("exports are off on this manager: none can be started", err=True)

    show(call(ctx, "POST", "/api/export/list", body=body, quiet=True), ctx.obj.json_output, for_people)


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

    def for_people(answer: dict) -> None:
        print(answer["url"])
        typer.echo(f"anyone holding this link downloads the file until {answer['expiresAt']}", err=True)

    answer = call(ctx, "POST", "/api/export/link", body={"id": export_id}, quiet=True)
    show(answer, ctx.obj.json_output, for_people)


@app.command("destinations")
@covers("POST", "/api/export/destinations")
def destinations(ctx: typer.Context):
    """Your tenant's export destinations: the names `qod export start` takes."""
    columns = ["name", "location", "maxBytes", "linkSeconds"]
    answer = call(ctx, "POST", "/api/export/destinations", body={}, quiet=True)
    show(answer, ctx.obj.json_output, lambda found: print_rows(found["destinations"], columns))
