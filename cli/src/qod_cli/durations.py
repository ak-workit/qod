"""Token lifetimes on the command line: a whole number with an optional unit (d, h, m, s)."""

import re

import typer

_UNITS = {"d": 86400, "h": 3600, "m": 60, "s": 1}
# The server's minimum (PatLifetime.MinSec).
MIN_LIFETIME_SEC = 3600
_PATTERN = re.compile(r"^(\d+)([dhms]?)$")


def parse_duration(text: str) -> int:
    """Seconds in `text`: 90d, 12h, 45m, 30s or 3600. Raises typer.BadParameter."""
    match = _PATTERN.match(text.strip().lower())
    if not match:
        raise typer.BadParameter(f"expected a duration such as 90d, 12h, 45m or 3600 (got: {text!r})")
    return int(match.group(1)) * _UNITS[match.group(2) or "s"]


def parse_lifetime(text: str) -> int:
    """A maximum token lifetime: a duration of 0 (none) or at least an hour. Raises
    typer.BadParameter with the server's own text (PatLifetime.valueError), so both read alike."""
    seconds = parse_duration(text)
    if 0 < seconds < MIN_LIFETIME_SEC:
        raise typer.BadParameter(
            f"a maximum token lifetime is 0 (none) or at least {MIN_LIFETIME_SEC} seconds (1h); got {seconds}"
        )
    return seconds


def show_duration(seconds: int) -> str:
    """90d, 12h, 45m, or seconds: the largest unit that divides it."""
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds > 0 and seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"
