import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

import typer

from ..config import save_profile
from ..durations import parse_duration
from ..output import render
from ..pat_replace import live_descendants, not_revocable, replacement_body
from ..registry import covers
from ..rest import ApiError, RestClient
from ._run import call

app = typer.Typer(help="Authentication: mode discovery and self-service password change.")


@app.command()
@covers("GET", "/api/auth/mode", {"tenant": "--tenant"})
def mode(ctx: typer.Context, tenant: str = typer.Option(None, "--tenant", help="Tenant to resolve auth mode for.")):
    """Show the auth mode (db or oidc) the manager expects."""
    call(ctx, "GET", "/api/auth/mode", params={"tenant": tenant})


def _password_from_stdin() -> str:
    """The first line of stdin with its line ending stripped (a CRLF too, as a file
    saved with Windows line endings delivers it). An empty line is refused before any
    request: nothing else is consulted, since no flag or env var ever carries a password."""
    password = sys.stdin.readline().removesuffix("\n").removesuffix("\r")
    if not password:
        typer.echo(
            "error: --password-stdin read no password from the first line of stdin", err=True
        )
        raise typer.Exit(1)
    return password


@covers(
    "POST",
    "/api/auth/login",
    {
        "username": "--username",
        "password": "(prompted, or the first line of stdin with --password-stdin)",
        "tenant": "--tenant",
    },
)
@covers("GET", "/api/config/client")
def login(
    ctx: typer.Context,
    url: str = typer.Option(None, "--url", help="Manager URL; defaults to the profile value."),
    username: str = typer.Option("admin", "--username"),
    tenant: str = typer.Option(
        None, "--tenant", help="Tenant for tenant-scoped logins (admins and regular users)."
    ),
    pool: str = typer.Option(None, "--pool", help="Default pool for qod sql; stored in the profile."),
    password_stdin: bool = typer.Option(
        False,
        "--password-stdin",
        help="Read the password from the first line of stdin instead of prompting (CI and "
        "scripts). No flag or environment variable ever carries a password.",
    ),
):
    """Mint a session, store it and the edge settings in the active profile."""
    settings = ctx.obj.settings
    manager_url = url or settings.manager_url
    if password_stdin:
        password = _password_from_stdin()
    else:
        password = typer.prompt("Password", hide_input=True)
    settings.manager_url = manager_url
    client = RestClient(settings)
    body = {"username": username, "password": password}
    if tenant is not None:
        body["tenant"] = tenant
    try:
        login_resp = client.request("POST", "/api/auth/login", body=body)
        edge = client.request("GET", "/api/config/client")
    except ApiError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(1)
    edge_host = edge.get("flightSqlHost", "")
    if edge_host in ("", "0.0.0.0"):
        edge_host = urlparse(manager_url).hostname or "localhost"
    save_profile(
        ctx.obj.profile,
        {
            "manager_url": manager_url,
            "token": login_resp["token"],
            "sql_user": username,
            # The FlightSQL realm `qod sql` authenticates in, from the manager's answer: a profile
            # left at `true` by `qod serve` would otherwise send a tenant user's login to the
            # superuser realm, where it fails as "Invalid password".
            "superuser": login_resp.get("superuser") is True,
            "tenant": tenant,
            "pool": pool,
            "edge_host": edge_host,
            "edge_port": edge.get("flightSqlPort", 31338),
            "edge_tls": edge.get("flightSqlTls", True),
        },
    )
    render(
        {"username": login_resp.get("username", username), "profile": ctx.obj.profile},
        ctx.obj.json_output,
    )


@app.command("change-password")
@covers(
    "POST",
    "/api/auth/change-password",
    {
        "tenant": "--tenant",
        "username": "--username",
        "currentPassword": "(prompted)",
        "newPassword": "(prompted)",
    },
)
def change_password(
    ctx: typer.Context,
    username: str = typer.Option(..., "--username"),
    tenant: str = typer.Option(None, "--tenant", help="Omit for a superuser account."),
):
    """Change your own password (works pre-login; the current password is the credential)."""
    current = typer.prompt("Current password", hide_input=True)
    new = typer.prompt("New password", hide_input=True, confirmation_prompt=True)
    call(
        ctx,
        "POST",
        "/api/auth/change-password",
        body={"tenant": tenant, "username": username, "currentPassword": current, "newPassword": new},
    )


@app.command("forgot-password")
@covers("POST", "/api/auth/forgot-password", {"tenant": "--tenant", "username": "--username"})
def forgot_password(
    ctx: typer.Context,
    username: str = typer.Option(..., "--username"),
    tenant: str = typer.Option(None, "--tenant", help="Omit for a superuser account."),
):
    """Request a password-reset link (always answers 200, account existence stays hidden)."""
    call(ctx, "POST", "/api/auth/forgot-password", body={"tenant": tenant, "username": username})


@app.command("reset-password")
@covers("POST", "/api/auth/reset-password", {"token": "(prompted)", "newPassword": "(prompted)"})
def reset_password(ctx: typer.Context):
    """Redeem a single-use reset link token and set a new password."""
    token = typer.prompt("Reset token")
    new = typer.prompt("New password", hide_input=True, confirmation_prompt=True)
    call(ctx, "POST", "/api/auth/reset-password", body={"token": token, "newPassword": new})


pat_app = typer.Typer(help="Personal access tokens for agents and scripts (MCP auth).")
app.add_typer(pat_app, name="pat")

VERB_CEILINGS = ("RO", "RW", "DDL", "ALL")


@pat_app.command()
@covers(
    "POST",
    "/api/auth/pat/create",
    {
        "name": "--name",
        "expiresAt": "--expires-at",
        "roles": "--role",
        "databases": "--database",
        "pools": "--pool",
        "tools": "--tool",
        "verbCeiling": "--verb-ceiling",
        "dropAdmin": "--drop-admin",
        "stmtTimeoutMs": "--stmt-timeout-ms",
        "maxRows": "--max-rows",
        "branchOnly": "--branch-only",
    },
)
def create(
    ctx: typer.Context,
    name: str = typer.Option(..., "--name", help="Label shown in listings."),
    expires_at: str = typer.Option(None, "--expires-at", help="Optional ISO-8601 expiry."),
    role: list[str] = typer.Option(
        None, "--role", help="Repeatable. Restrict the token to these roles; omit for unrestricted."
    ),
    database: list[str] = typer.Option(
        None,
        "--database",
        help="Repeatable. Restrict the token to these databases; omit for unrestricted.",
    ),
    pool: list[str] = typer.Option(
        None, "--pool", help="Repeatable. Restrict the token to these pools; omit for unrestricted."
    ),
    tool: list[str] = typer.Option(
        None,
        "--tool",
        help="Repeatable. Restrict the token to these MCP tools or `rest` (see `qod auth pat "
        "tools`); omit for unrestricted. Such a token holds no admin standing on the REST API.",
    ),
    verb_ceiling: str = typer.Option(
        None,
        "--verb-ceiling",
        help="Cap the token's write power: RO, RW, DDL or ALL (case-insensitive).",
    ),
    drop_admin: bool = typer.Option(
        False,
        "--drop-admin",
        help="Strip the owner's superuser/admin standing from this token (implied by --role, "
        "--database, --pool, --branch-only and a --verb-ceiling of RW or DDL).",
    ),
    stmt_timeout_ms: int = typer.Option(
        None, "--stmt-timeout-ms", help="Per-statement timeout for this token, in milliseconds."
    ),
    max_rows: int = typer.Option(None, "--max-rows", help="Row cap for this token's queries."),
    branch_only: bool = typer.Option(
        False,
        "--branch-only",
        help="Writes (INSERT/UPDATE/DELETE/DDL) only on a branch, never on the live database.",
    ),
):
    """Create a PAT. The token is printed ONCE; store it now.

    Scope flags narrow the token below the owner's own grants; a flag left out means
    unrestricted on that axis, not empty. A token restricted with --role, --database, --pool,
    --branch-only or a --verb-ceiling of RW or DDL holds no admin standing on the REST API or
    MCP, and one restricted with --tool holds none on the REST API; mint admin automation
    without them.
    """
    body = {"name": name, "expiresAt": expires_at, "dropAdmin": drop_admin}
    if branch_only:
        body["branchOnly"] = True
    if role:
        body["roles"] = list(role)
    if database:
        body["databases"] = list(database)
    if pool:
        body["pools"] = list(pool)
    if tool:
        body["tools"] = list(tool)
    if verb_ceiling is not None:
        upper = verb_ceiling.upper()
        if upper not in VERB_CEILINGS:
            raise typer.BadParameter(
                f"--verb-ceiling must be one of {', '.join(VERB_CEILINGS)} (got: {verb_ceiling!r})"
            )
        body["verbCeiling"] = upper
    if stmt_timeout_ms is not None:
        body["stmtTimeoutMs"] = stmt_timeout_ms
    if max_rows is not None:
        body["maxRows"] = max_rows
    call(ctx, "POST", "/api/auth/pat/create", body=body)


@pat_app.command("list")
@covers("POST", "/api/auth/pat/list")
def list_(ctx: typer.Context):
    """List your PATs (never shows token values)."""
    call(ctx, "POST", "/api/auth/pat/list")


@pat_app.command()
@covers("GET", "/api/auth/pat/tools")
def tools(ctx: typer.Context):
    """List the names valid for --tool: every MCP tool and `rest` (the REST data edge)."""
    call(ctx, "GET", "/api/auth/pat/tools")


@pat_app.command()
@covers("POST", "/api/auth/pat/revoke", {"id": "--id"})
def revoke(ctx: typer.Context, id: str = typer.Option(..., "--id")):
    """Revoke a PAT immediately."""
    call(ctx, "POST", "/api/auth/pat/revoke", body={"id": id})


@pat_app.command()
@covers("POST", "/api/auth/pat/delete", {"id": "--id"})
def delete(ctx: typer.Context, id: str = typer.Option(..., "--id")):
    """Delete a revoked or expired PAT from the listing (revoke live ones first)."""
    call(ctx, "POST", "/api/auth/pat/delete", body={"id": id})


@pat_app.command()
def replace(
    ctx: typer.Context,
    id: str = typer.Argument(..., help="The token to replace (see `qod auth pat list`)."),
    name: str = typer.Option(None, "--name", help="Name of the new token; the old one's by default."),
    expires_in: str = typer.Option(
        None,
        "--expires-in",
        help="Lifetime of the new token (90d, 12h, 45m, 30s); the old one's by default, at most "
        "your maximum.",
    ),
    revoke_old: bool = typer.Option(
        False, "--revoke-old", help="Revoke the old token once the new one exists."
    ),
):
    """Create a token with the settings of an existing one, to put in its place.

    The old token keeps working until it expires unless --revoke-old is given, so the app can be
    switched over first. Signed in with a token (QOD_TOKEN), the new one is that token's child and
    ends no later than it: run `qod login` for a full lifetime. Revoking the old token also revokes
    every token made from it; --revoke-old says how many.
    """
    # Every route it calls is covered by its own command (pat list, whoami, pat create, pat revoke).
    seconds = parse_duration(expires_in) if expires_in is not None else None
    if seconds is not None and seconds <= 0:
        # 0 means "no maximum" to `set-pat-max-ttl`, never "no expiry" here: refused before any request.
        typer.echo("error: --expires-in must be a positive duration", err=True)
        raise typer.Exit(1)
    by_token = (ctx.obj.settings.token or "").startswith("qod_pat_")
    tokens = (call(ctx, "POST", "/api/auth/pat/list", quiet=True) or {}).get("tokens", [])
    entry = next((t for t in tokens if t.get("id") == id), None)
    if entry is None:
        if by_token:
            # pat/list shows a token only the tokens made from it, never itself (owner, Q8).
            typer.echo(
                "error: signed in with a token, you see only the tokens made from it; to replace "
                "this token or any other, sign in with `qod login` and run this again",
                err=True,
            )
        else:
            typer.echo(f"error: no token {id}; see `qod auth pat list`", err=True)
        raise typer.Exit(1)
    now = datetime.now(timezone.utc)
    # Decided before anything is created: an old token with nothing left to revoke is not sent to
    # pat/revoke, whose 404 would exit 1 with the new token already made.
    skip_revoke = not_revocable(entry, now) if revoke_old else None
    me = call(ctx, "GET", "/api/auth/whoami", quiet=True) or {}
    body = replacement_body(entry, now, me.get("patMaxTtlSec"), seconds, name)
    call(ctx, "POST", "/api/auth/pat/create", body=body)
    if by_token:
        typer.echo(
            "note: it ends no later than the token you signed in with; "
            "run `qod login` for a full lifetime",
            err=True,
        )
    if revoke_old and skip_revoke:
        typer.echo(f"note: {id} {skip_revoke}; nothing more to revoke", err=True)
    elif revoke_old:
        also = live_descendants(id, tokens, now)
        # Quiet: the create answer, which shows the new secret once, stays the only document on stdout.
        revoked = call(ctx, "POST", "/api/auth/pat/revoke", body={"id": id}, quiet=True) or {}
        typer.echo(f"note: revoked {id}", err=True)
        if also:
            noun = "live token" if also == 1 else "live tokens"
            typer.echo(f"note: also revoked {also} {noun} made from {id}", err=True)
        killed = revoked.get("killedStatements") or 0
        if killed:
            stopped = (
                "1 running statement of the revoked tokens was stopped"
                if killed == 1
                else f"{killed} running statements of the revoked tokens were stopped"
            )
            typer.echo(f"note: {stopped}", err=True)


@covers("POST", "/api/auth/logout")
def logout(ctx: typer.Context):
    """Revoke the current session token."""
    call(ctx, "POST", "/api/auth/logout")


@covers("GET", "/api/auth/whoami")
def whoami(ctx: typer.Context):
    """Show who the current credential signs in as: the qod login session, or a
    personal access token in QOD_TOKEN."""
    call(ctx, "GET", "/api/auth/whoami")
