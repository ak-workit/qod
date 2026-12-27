"""`qod tenant export-destination ...`: a tenant's export destinations, its admins' to manage. The
secret is read from stdin or a prompt, never argv (shell history, `ps`)."""

from __future__ import annotations

import sys

import typer

from ..output import render
from ..registry import covers
from ..rest import UNTIL_ANSWERED
from ._run import call
from .export import print_fields, print_rows

app = typer.Typer(
    help="Export destinations: the object-store folders a tenant's query exports go to, each with "
    "keys that may write there, and read there for download links."
)

_TENANT = typer.Argument(..., metavar="TENANT", help="The tenant's id.")
_NAME = typer.Argument(..., metavar="NAME", help="The destination's name.")
_SECRET_STDIN = typer.Option(False, "--secret-stdin", help="Read the secret access key from stdin.")
_SECRET_PROMPT = typer.Option(
    False, "--secret-prompt", help="Prompt for the secret access key (hidden, confirmed)."
)

_ENDPOINT = (
    "host[:port] (http:// for plain HTTP): only one the operator allows (QOD_USER_S3_ALLOWED_ENDPOINTS); "
    "none for AWS."
)
_LINK_SECONDS = "How long a download link lives, in seconds; 0 for no links."

_COLUMNS = [
    "name",
    "location",
    "accessKeyId",
    "region",
    "endpoint",
    "urlStyle",
    "maxBytes",
    "linkSeconds",
    "updatedAt",
    "createdBy",
]


def _read_secret(stdin: bool, prompt: bool) -> str | None:
    """The secret access key, from stdin or a confirmed prompt; None when neither was asked for."""
    if stdin and prompt:
        raise typer.BadParameter("pass exactly one of --secret-stdin / --secret-prompt")
    if stdin:
        value = sys.stdin.read().rstrip("\r\n")
    elif prompt:
        value = typer.prompt("Secret access key", hide_input=True, confirmation_prompt=True)
    else:
        return None
    if not value.strip():
        raise typer.BadParameter("the secret access key read is blank")
    return value


def _send(ctx: typer.Context, path: str, body: dict, **options) -> None:
    """Sends `body` with the options that were given, and shows the destination answered. A write
    that tries the keys waits for as long as the manager waits for the store, which it bounds."""
    body.update({name: value for name, value in options.items() if value is not None})
    answer = call(ctx, "POST", path, body=body, quiet=True, timeout=UNTIL_ANSWERED)
    if ctx.obj.json_output:
        render(answer, True)
    else:
        print_fields(answer)


@app.command("list")
@covers("POST", "/api/tenant/export-destination/list", {"tenant": "TENANT"})
def list_destinations(ctx: typer.Context, tenant: str = _TENANT):
    """The tenant's destinations, with their key ids and never a secret."""
    answer = call(ctx, "POST", "/api/tenant/export-destination/list", body={"tenant": tenant}, quiet=True)
    if ctx.obj.json_output:
        render(answer, True)
    else:
        print_rows(answer["destinations"], _COLUMNS)


@app.command("add")
@covers(
    "POST",
    "/api/tenant/export-destination/add",
    {
        "tenant": "TENANT",
        "name": "NAME",
        "location": "LOCATION",
        "accessKeyId": "--access-key-id",
        "secretAccessKey": "--secret-stdin/--secret-prompt",
        "region": "--region",
        "endpoint": "--endpoint",
        "urlStyle": "--url-style",
        "maxBytes": "--max-bytes",
        "linkSeconds": "--link-seconds",
    },
)
def add(
    ctx: typer.Context,
    tenant: str = _TENANT,
    name: str = _NAME,
    location: str = typer.Argument(
        ..., metavar="LOCATION", help="s3://<bucket>/<folder>/, never a bucket's root."
    ),
    access_key_id: str = typer.Option(..., "--access-key-id", help="The access key id."),
    secret_stdin: bool = _SECRET_STDIN,
    secret_prompt: bool = _SECRET_PROMPT,
    region: str = typer.Option(
        None, "--region", help="The bucket's region; AWS needs it outside us-east-1."
    ),
    endpoint: str = typer.Option(None, "--endpoint", help=_ENDPOINT),
    url_style: str = typer.Option(None, "--url-style", help="path or vhost."),
    max_bytes: int = typer.Option(
        None, "--max-bytes", help="The largest file, in bytes; the manager's own limit by default."
    ),
    link_seconds: int = typer.Option(
        None, "--link-seconds", help=f"{_LINK_SECONDS} By default 900, or the manager's maximum when lower."
    ),
):
    """Add a destination. The manager checks the keys by uploading one byte in an upload it then
    aborts."""
    secret = _read_secret(secret_stdin, secret_prompt)
    if secret is None:
        raise typer.BadParameter("pass exactly one of --secret-stdin / --secret-prompt")
    _send(
        ctx,
        "/api/tenant/export-destination/add",
        {"tenant": tenant, "name": name, "location": location, "accessKeyId": access_key_id},
        secretAccessKey=secret,
        region=region,
        endpoint=endpoint,
        urlStyle=url_style,
        maxBytes=max_bytes,
        linkSeconds=link_seconds,
    )


@app.command("update")
@covers(
    "POST",
    "/api/tenant/export-destination/update",
    {
        "tenant": "TENANT",
        "name": "NAME",
        "location": "--location",
        "accessKeyId": "--access-key-id",
        "secretAccessKey": "--secret-stdin/--secret-prompt",
        "region": "--region",
        "endpoint": "--endpoint",
        "urlStyle": "--url-style",
        "maxBytes": "--max-bytes",
        "linkSeconds": "--link-seconds",
    },
)
def update(
    ctx: typer.Context,
    tenant: str = _TENANT,
    name: str = _NAME,
    location: str = typer.Option(None, "--location", help="s3://<bucket>/<folder>/, never a bucket's root."),
    access_key_id: str = typer.Option(None, "--access-key-id", help="The access key id."),
    secret_stdin: bool = _SECRET_STDIN,
    secret_prompt: bool = _SECRET_PROMPT,
    region: str = typer.Option(None, "--region", help="The bucket's region; empty clears it."),
    endpoint: str = typer.Option(None, "--endpoint", help=f"{_ENDPOINT} Empty clears it."),
    url_style: str = typer.Option(None, "--url-style", help="path or vhost; empty clears it."),
    max_bytes: int = typer.Option(
        None, "--max-bytes", help="The largest file, in bytes; 0 clears it, for the manager's own limit."
    ),
    link_seconds: int = typer.Option(None, "--link-seconds", help=_LINK_SECONDS),
):
    """Change a destination; what is left out stays as it is. A change of the location, endpoint,
    region, URL style or key id needs the secret again."""
    _send(
        ctx,
        "/api/tenant/export-destination/update",
        {"tenant": tenant, "name": name},
        location=location,
        accessKeyId=access_key_id,
        secretAccessKey=_read_secret(secret_stdin, secret_prompt),
        region=region,
        endpoint=endpoint,
        urlStyle=url_style,
        maxBytes=max_bytes,
        linkSeconds=link_seconds,
    )


@app.command("remove")
@covers("POST", "/api/tenant/export-destination/remove", {"tenant": "TENANT", "name": "NAME"})
def remove(ctx: typer.Context, tenant: str = _TENANT, name: str = _NAME):
    """Remove a destination. Exports running there publish nothing, unless already completing;
    published files stay, without links."""
    _send(ctx, "/api/tenant/export-destination/remove", {"tenant": tenant, "name": name})
