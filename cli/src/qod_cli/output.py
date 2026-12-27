"""Human-readable Rich rendering, or raw JSON with --json (the stable
scripting interface)."""

from __future__ import annotations

import json
import unicodedata
from typing import Any, Callable

from rich.console import Console
from rich.table import Table
from rich.text import Text

_console = Console(soft_wrap=True)

# They make a terminal show the letters after them in another order than they are. No text needs them,
# one in a right-to-left language included. Their Unicode category (Cf) also holds the joiners some
# languages do need, so they are listed.
_REORDERING = frozenset(map(chr, [*range(0x202A, 0x202F), *range(0x2066, 0x206A)]))


def _cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, default=str)
    return str(value)


def _table_cell(value: Any) -> Text:
    """The value as plain text: Rich would read `[...]` in a string cell as markup."""
    return Text(_cell(value))


def _render_rows(rows: list[dict]) -> None:
    columns: list[str] = []
    for row in rows:
        for key in row:
            if key not in columns:
                columns.append(key)
    table = Table(show_header=True, header_style="bold")
    for col in columns:
        table.add_column(col)
    for row in rows:
        table.add_row(*(_table_cell(row.get(col)) for col in columns))
    _console.print(table)


def render(data: Any, as_json: bool) -> None:
    if as_json:
        print(json.dumps(data, indent=2, default=str))
        return
    if data is None:
        print("ok")
        return
    if isinstance(data, str):
        print(data)
        return
    if isinstance(data, dict) and len(data) == 1:
        (only_value,) = data.values()
        if isinstance(only_value, list):
            data = only_value
    if isinstance(data, list):
        if data and all(isinstance(item, dict) for item in data):
            _render_rows(data)
        else:
            for item in data:
                print(_cell(item))
        return
    if isinstance(data, dict):
        table = Table(show_header=False)
        table.add_column("key", style="bold")
        table.add_column("value")
        for key, value in data.items():
            table.add_row(key, _table_cell(value))
        _console.print(table)
        return
    print(_cell(data))


def show(data: Any, as_json: bool, for_people: Callable[[Any], None]) -> None:
    """The manager's answer as it came with --json, else what `for_people` prints of it."""
    if as_json:
        render(data, True)
    else:
        for_people(data)


def _visible(text: str) -> str:
    """`text` with every control character but the tab as its escape: a statement, a name or an error
    can be another user's text, and a raw one could move the cursor, recolour or retitle the terminal,
    or show a text as another one."""

    def shown(c: str) -> str:
        if c in _REORDERING:
            return f"\\u{ord(c):04x}"
        return f"\\x{ord(c):02x}" if c != "\t" and unicodedata.category(c) == "Cc" else c

    return "".join(map(shown, text))


def visible_lines(text: str) -> list[str]:
    """The lines of `text`, its control characters as escapes."""
    # Not `splitlines`: it also ends a line at a lone CR and at some C1 characters.
    return [_visible(line) for line in text.replace("\r\n", "\n").removesuffix("\n").split("\n")]


def print_fields(data: dict) -> None:
    """One `name value` line per field that has a value, whole: `render`'s table cuts a value to
    the terminal's width, and a location cut there is of no use."""
    shown = {name: _cell(value) for name, value in data.items() if value is not None}
    width = max(map(len, shown), default=0)
    for name, value in shown.items():
        first, *rest = visible_lines(value)
        print(f"{name:<{width}}  {first}".rstrip())
        for line in rest:
            print(f"{'':<{width}}  {line}".rstrip())


def print_rows(rows: list[dict], columns: list[str]) -> None:
    """`rows` as a table of `columns` alone, one line each and no value cut: a terminal narrower than
    a row wraps it, so that an id or a name can always be copied."""
    if not rows:
        return
    table = Table(box=None, pad_edge=False, header_style="bold")
    for column in columns:
        table.add_column(column, no_wrap=True)
    for row in rows:
        cells = (_visible(_cell(row.get(column))).replace("\t", "\\x09") for column in columns)
        table.add_row(*map(Text, cells))
    # A table takes the width it needs of the console's, and cuts its cells only past that.
    Console(soft_wrap=True, width=100_000).print(table)
