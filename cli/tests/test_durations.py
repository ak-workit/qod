"""Token lifetimes on the command line: 90d, 12h, 45m, 30s or plain seconds."""

import pytest
import typer

from qod_cli.durations import parse_duration, parse_lifetime, show_duration


@pytest.mark.parametrize(
    "text,seconds",
    [("90d", 7776000), ("12h", 43200), ("45m", 2700), ("30s", 30), ("3600", 3600), ("0", 0), (" 7D ", 604800)],
)
def test_parse(text, seconds):
    assert parse_duration(text) == seconds


@pytest.mark.parametrize("text", ["", "d", "-1d", "1.5h", "7 days", "1w"])
def test_parse_refuses(text):
    with pytest.raises(typer.BadParameter):
        parse_duration(text)


@pytest.mark.parametrize("seconds,text", [(7776000, "90d"), (43200, "12h"), (2700, "45m"), (90, "90s"), (0, "0s")])
def test_show(seconds, text):
    assert show_duration(seconds) == text


def test_lifetime_holds_the_server_minimum():
    assert parse_lifetime("1h") == 3600
    assert parse_lifetime("0") == 0
    with pytest.raises(typer.BadParameter) as e:
        parse_lifetime("45m")
    # The server's own text (PatLifetime.valueError), so both read alike.
    assert "a maximum token lifetime is 0 (none) or at least 3600 seconds (1h); got 2700" in str(e.value)
