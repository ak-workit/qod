"""The body of a replacement token: the old token's settings, its lifetime capped at the maximum."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

_COPIED = ("roles", "databases", "pools", "tools", "verbCeiling", "stmtTimeoutMs", "maxRows")


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _iso(d: datetime) -> str:
    return d.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def lifetime_seconds(entry: dict, max_sec: int | None) -> int | None:
    """The old token's listed expiry minus its creation, capped at `max_sec`; `max_sec` when it had
    none; None when neither."""
    if entry.get("expiresAt"):
        life = int((_parse(entry["expiresAt"]) - _parse(entry["createdAt"])).total_seconds())
        seconds = min(life, max_sec) if max_sec else life
    else:
        seconds = max_sec or None
    return seconds


def live_descendants(token_id: str, tokens: list[dict], now: datetime) -> int:
    """How many live tokens (not revoked, not expired) were made from `token_id`, at any depth:
    revoking it revokes them too."""
    children: dict = {}
    for t in tokens:
        children.setdefault(t.get("parentId"), []).append(t)
    count, stack = 0, [token_id]
    while stack:
        for child in children.get(stack.pop(), []):
            stack.append(child["id"])
            ends = child.get("expiresAt")
            if not child.get("revoked") and (not ends or _parse(ends) > now):
                count += 1
    return count


def not_revocable(entry: dict, now: datetime) -> str | None:
    """Why `entry` (a `pat/list` token) has nothing left to revoke, worded for a note, or None when
    it can be revoked. As the console's `patActions`: a live token can, and so can one a maximum
    stopped (revoking makes the stop final); a revoked one, or one its own expiry ended, cannot."""
    if entry.get("revoked"):
        return "is already revoked"
    ends = entry.get("expiresAt")
    if ends and _parse(ends) <= now and entry.get("limitedBy") in (None, "token"):
        return "has already expired"
    return None


def replacement_body(entry: dict, now: datetime, max_sec: int | None, expires_in: int | None,
                     name: str | None) -> dict:
    """The `pat/create` body that replaces `entry` (a `pat/list` token). A lifetime of 0 gives an
    expiry of `now`, which the manager refuses, never a token without an expiry."""
    scope = entry.get("scope") or {}
    seconds = expires_in if expires_in is not None else lifetime_seconds(entry, max_sec)
    body: dict = {
        "name": name or entry["name"],
        "expiresAt": _iso(now + timedelta(seconds=seconds)) if seconds is not None else None,
        "dropAdmin": bool(scope.get("dropAdmin")),
    }
    for key in _COPIED:
        if scope.get(key) is not None:
            body[key] = scope[key]
    if scope.get("branchOnly"):
        body["branchOnly"] = True
    return body
