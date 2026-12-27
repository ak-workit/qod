import json

import pytest

from qod_cli.output import print_fields, print_rows, render, show


def test_json_mode(capsys):
    render({"a": 1}, as_json=True)
    assert json.loads(capsys.readouterr().out) == {"a": 1}


def test_none_prints_ok(capsys):
    render(None, as_json=False)
    assert capsys.readouterr().out.strip() == "ok"


def test_string_prints_raw(capsys):
    render("plain text", as_json=False)
    assert capsys.readouterr().out.strip() == "plain text"


def test_list_of_dicts_prints_table(capsys):
    render([{"id": "t1", "name": "acme"}, {"id": "t2", "name": "globex"}], as_json=False)
    out = capsys.readouterr().out
    assert "acme" in out and "globex" in out and "id" in out


def test_single_list_key_unwrapped(capsys):
    render({"tenants": [{"id": "t1"}]}, as_json=False)
    assert "t1" in capsys.readouterr().out


def test_plain_dict_prints_key_value(capsys):
    render({"username": "admin", "superuser": True}, as_json=False)
    out = capsys.readouterr().out
    assert "username" in out and "admin" in out


def test_nested_values_json_encoded(capsys):
    render([{"id": "x", "cfg": {"k": "v"}}], as_json=False)
    assert '{"k": "v"}' in capsys.readouterr().out


def test_brackets_in_a_table_value_print_as_text(capsys):
    # Rich reads [...] in a cell as markup, and a token's name is its owner's choice.
    render({"tokens": [{"name": "laptop [prod]"}, {"name": "ci [/x]"}]}, as_json=False)
    out = capsys.readouterr().out
    assert "laptop [prod]" in out and "ci [/x]" in out
    render({"name": "ci [/x]", "tags": ["[bold]"]}, as_json=False)
    out = capsys.readouterr().out
    assert "ci [/x]" in out and '["[bold]"]' in out


def test_brackets_in_a_plain_list_print_unchanged(capsys):
    render(["laptop [prod]", "ci [/x]"], as_json=False)
    assert capsys.readouterr().out == "laptop [prod]\nci [/x]\n"


# ESC (a colour, a title), BEL, a lone CR (it writes over the line) and CSI, a C1 character that
# some terminals read as ESC [; then two that make a terminal show the letters after them in another
# order than they are.
HOSTILE = "a\x1b[31mb\x07c\rd\x9b2Je\u202ef\u2066g"
HOSTILE_SHOWN = "a\\x1b[31mb\\x07c\\x0dd\\x9b2Je\\u202ef\\u2066g"


def test_print_fields_shows_control_characters_as_escapes(capsys):
    print_fields({"user": HOSTILE, "sql": f"SELECT\t1\r\n-- {HOSTILE}\nFROM t\n", "error": HOSTILE})
    assert capsys.readouterr().out == (
        f"user   {HOSTILE_SHOWN}\n"
        "sql    SELECT\t1\n"
        f"       -- {HOSTILE_SHOWN}\n"
        "       FROM t\n"
        f"error  {HOSTILE_SHOWN}\n"
    )


def test_print_rows_shows_control_characters_as_escapes_and_keeps_one_line_a_row(capsys):
    # A tab would move the row's other cells out of their columns.
    print_rows([{"user": HOSTILE + "\nh\ti", "id": 1}], ["user", "id"])
    head, row = capsys.readouterr().out.splitlines()
    assert row.split() == [HOSTILE_SHOWN + "\\x0ah\\x09i", "1"]


def test_letters_of_a_right_to_left_language_stay_as_they_are(capsys):
    print_fields({"name": "\u05e9\u05dc\u05d5\u05dd \u200f\u0645\u0631\u062d\u0628\u0627"})
    assert capsys.readouterr().out == "name  \u05e9\u05dc\u05d5\u05dd \u200f\u0645\u0631\u062d\u0628\u0627\n"


@pytest.mark.parametrize("as_json", [True, False])
def test_show_prints_the_answer_or_what_a_person_reads(capsys, as_json):
    show({"user": HOSTILE}, as_json, lambda answer: print("for people", len(answer)))
    out = capsys.readouterr().out
    if as_json:
        assert json.loads(out) == {"user": HOSTILE}
    else:
        assert out == "for people 1\n"
