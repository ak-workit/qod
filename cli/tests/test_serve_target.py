import csv
import io
import os
import shutil
import subprocess
import sys

import pytest

from qod_cli.serve_target import (
    ServeTarget,
    TargetError,
    composed_db_name,
    require_valid_name,
    resolve,
    sanitize_name,
)


def test_bare_target_is_a_fresh_ducklake(tmp_path):
    t = resolve(None, data_root=tmp_path)
    assert t.kind == "ducklake"
    assert t.name == "main"
    assert t.data_path == (tmp_path / "ducklake" / "main").resolve().as_posix()
    assert t.metastore == {}
    assert t.init_sql == ""


def test_duckdb_file_target(tmp_path):
    f = tmp_path / "sales.duckdb"
    f.write_bytes(b"")
    t = resolve(str(f), data_root=tmp_path)
    assert t.kind == "duckdb-file"
    assert t.name == "sales"
    assert t.data_path == f.resolve().as_posix()
    assert t.metastore == {"dbName": "sales", "schemaName": "main"}


def test_duckdb_file_honors_schema_override(tmp_path):
    f = tmp_path / "sales.duckdb"
    f.write_bytes(b"")
    t = resolve(str(f), schema="analytics", data_root=tmp_path)
    assert t.metastore["schemaName"] == "analytics"


def test_local_directory_becomes_views(tmp_path):
    data = tmp_path / "data"
    (data / "orders").mkdir(parents=True)
    (data / "orders" / "part-0.parquet").write_bytes(b"")
    (data / "customers.parquet").write_bytes(b"")
    (data / "regions.csv").write_text("a,b\n")
    (data / "_ignored.parquet").write_bytes(b"")
    t = resolve(str(data), data_root=tmp_path)
    assert t.kind == "memory"
    assert t.name == "data"
    assert t.data_path == ""
    assert 'CREATE OR REPLACE SECURE VIEW "customers" AS SELECT * FROM system.main.read_parquet(' in t.init_sql
    assert 'CREATE OR REPLACE SECURE VIEW "regions" AS SELECT * FROM system.main.read_csv(' in t.init_sql
    assert 'CREATE OR REPLACE SECURE VIEW "orders" AS SELECT * FROM system.main.read_parquet(' in t.init_sql
    assert "hive_partitioning = true" in t.init_sql
    assert "_ignored" not in t.init_sql



def test_served_files_are_never_plain_views(tmp_path):
    # Under node enforcement a plain view's reader is judged with the reader's own rights, on a path
    # the tenant never authorized; a secure view's reader runs with the view owner's rights.
    data = tmp_path / "data"
    data.mkdir()
    (data / "customers.parquet").write_bytes(b"")
    (data / "regions.csv").write_text("a,b\n")
    t = resolve(str(data), data_root=tmp_path)
    views = [line for line in t.init_sql.splitlines() if " VIEW " in line]
    assert views and all(v.startswith("CREATE OR REPLACE SECURE VIEW ") for v in views)
    # The reader is qualified: no macro a user creates in the view's schema can stand in for it.
    assert all(" AS SELECT * FROM system.main.read_" in v for v in views)

def test_empty_directory_is_an_error(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(TargetError, match="no parquet or csv files"):
        resolve(str(empty), data_root=tmp_path)


def test_single_parquet_file(tmp_path):
    f = tmp_path / "events.parquet"
    f.write_bytes(b"")
    t = resolve(str(f), data_root=tmp_path)
    assert t.kind == "memory"
    assert t.name == "events"
    assert 'VIEW "events"' in t.init_sql


def test_missing_target_is_an_error(tmp_path):
    with pytest.raises(TargetError, match="does not exist"):
        resolve(str(tmp_path / "nope.duckdb"), data_root=tmp_path)


def test_unsupported_file_type_is_an_error(tmp_path):
    f = tmp_path / "notes.txt"
    f.write_text("hi")
    with pytest.raises(TargetError, match="cannot serve"):
        resolve(str(f), data_root=tmp_path)


def test_remote_prefix_gets_one_glob_view(tmp_path):
    t = resolve("s3://bucket/sales/", object_store={"s3_region": "eu-west-1"}, data_root=tmp_path)
    assert t.kind == "memory"
    assert t.name == "sales"
    # The prefix rides dataPath purely as the object-store SCOPE.
    assert t.data_path == "s3://bucket/sales/"
    assert t.object_store == {"s3_region": "eu-west-1"}
    assert "s3://bucket/sales/**/*.parquet" in t.init_sql
    assert t.init_sql.count("CREATE OR REPLACE SECURE VIEW") == 1


def test_remote_prefix_with_explicit_tables(tmp_path):
    t = resolve(
        "s3://bucket/wh/",
        tables=["orders=s3://bucket/wh/orders/**/*.parquet", "items=s3://bucket/wh/items/*.parquet"],
        data_root=tmp_path,
    )
    assert t.init_sql.count("CREATE OR REPLACE SECURE VIEW") == 2
    assert 'VIEW "orders"' in t.init_sql
    assert 'VIEW "items"' in t.init_sql


def test_malformed_table_spec_is_an_error(tmp_path):
    with pytest.raises(TargetError, match="NAME=GLOB"):
        resolve("s3://bucket/wh/", tables=["orders"], data_root=tmp_path)


def test_glob_target(tmp_path):
    (tmp_path / "a.parquet").write_bytes(b"")
    (tmp_path / "b.parquet").write_bytes(b"")
    t = resolve(str(tmp_path / "*.parquet"), name="stuff", data_root=tmp_path)
    assert t.kind == "memory"
    assert t.name == "stuff"
    assert t.init_sql.count("CREATE OR REPLACE SECURE VIEW") == 1


def test_glob_matching_nothing_is_an_error(tmp_path):
    with pytest.raises(TargetError, match="matched no"):
        resolve(str(tmp_path / "*.parquet"), data_root=tmp_path)


def test_kind_is_refused_on_a_glob_and_names_the_accepted_kinds(tmp_path):
    # Round 2 item 3: the message used to just say "only applies to a directory or
    # a remote prefix" without saying what DOES apply there.
    with pytest.raises(TargetError, match="'ducklake' or 'memory'"):
        resolve(str(tmp_path / "*.parquet"), kind="ducklake", data_root=tmp_path)


def test_name_override_wins(tmp_path):
    f = tmp_path / "sales.duckdb"
    f.write_bytes(b"")
    t = resolve(str(f), name="warehouse", data_root=tmp_path)
    assert t.name == "warehouse"
    assert t.metastore["dbName"] == "warehouse"


def test_undeivable_name_is_an_error(tmp_path):
    f = tmp_path / "---.duckdb"
    f.write_bytes(b"")
    with pytest.raises(TargetError, match="--name"):
        resolve(str(f), data_root=tmp_path)


def test_sql_string_literals_are_escaped(tmp_path):
    odd = tmp_path / "it's data"
    odd.mkdir()
    (odd / "t.parquet").write_bytes(b"")
    t = resolve(str(odd), name="odd", data_root=tmp_path)
    assert "it''s data" in t.init_sql


def test_kind_ducklake_on_a_remote_prefix(tmp_path):
    # An s3 prefix that holds a DuckLake's data files, not loose parquet to view.
    t = resolve("s3://bucket/lake/", kind="ducklake", object_store={"s3_region": "eu-west-1"},
                data_root=tmp_path)
    assert t.kind == "ducklake"
    assert t.name == "lake"
    assert t.data_path == "s3://bucket/lake/"
    assert t.metastore == {}
    assert t.init_sql == ""
    assert t.object_store == {"s3_region": "eu-west-1"}


def test_kind_ducklake_on_a_local_directory(tmp_path):
    lake = tmp_path / "lakedata"
    lake.mkdir()
    t = resolve(str(lake), kind="ducklake", data_root=tmp_path)
    assert t.kind == "ducklake"
    assert t.name == "lakedata"
    assert t.data_path == lake.resolve().as_posix()
    assert t.init_sql == ""


def test_kind_is_refused_on_a_single_file(tmp_path):
    f = tmp_path / "sales.duckdb"
    f.write_bytes(b"")
    with pytest.raises(TargetError, match="only applies"):
        resolve(str(f), kind="ducklake", data_root=tmp_path)


def test_unknown_kind_is_an_error(tmp_path):
    with pytest.raises(TargetError, match="ducklake"):
        resolve("s3://bucket/x/", kind="sqlite", data_root=tmp_path)


def test_unsupported_kind_is_refused_on_a_directory(tmp_path):
    # F5: _resolve_local's directory arm only understands kind=="ducklake"; any
    # OTHER non-None kind must be refused rather than silently degrading to
    # memory views (which is what "duckdb-file" on a directory did before). The
    # match string deliberately avoids "ducklake": tmp_path embeds the test's own
    # name, and "ducklake" would spuriously self-match through a directory path
    # like .../test_.../lakedata.
    lake = tmp_path / "lakedata"
    lake.mkdir()
    with pytest.raises(TargetError, match="only applies"):
        resolve(str(lake), kind="duckdb-file", data_root=tmp_path)


def test_kind_memory_is_accepted_on_a_remote_prefix(tmp_path):
    # kind="memory" is the default behavior spelled out explicitly, not an error.
    t = resolve("s3://bucket/sales/", kind="memory", data_root=tmp_path)
    assert t.kind == "memory"
    assert "s3://bucket/sales/**/*.parquet" in t.init_sql


def test_unsupported_kind_is_refused_on_a_remote_prefix(tmp_path):
    with pytest.raises(TargetError, match="only applies"):
        resolve("s3://bucket/sales/", kind="duckdb-file", data_root=tmp_path)


def test_gcs_alias_normalizes_to_gs(tmp_path):
    # DuckDB and ObjectStoreSecret both speak "gs"; "gcs" is accepted as a
    # user-friendly alias and normalized to "gs" before it becomes the dataPath.
    t = resolve("gcs://bucket/x/", data_root=tmp_path)
    assert t.data_path == "gs://bucket/x/"
    assert "gs://bucket/x/**/*.parquet" in t.init_sql


@pytest.mark.parametrize(
    "raw,expected",
    [("sales", "sales"), ("My-Data", "my_data"), ("2024", "db_2024"), ("a.b.c", "a_b_c")],
)
def test_sanitize_name(raw, expected):
    assert sanitize_name(raw) == expected


def test_require_valid_name_rejects_bad_identifiers():
    with pytest.raises(TargetError, match="--name"):
        require_valid_name("", "x")
    with pytest.raises(TargetError, match="--name"):
        require_valid_name("9lives", "x")
    # What the server refuses for a new name: `__`, or an underscore at either end.
    for name in ("a__b", "_a", "a_", "__br_x"):
        with pytest.raises(TargetError, match="--name"):
            require_valid_name(name, "x")
    assert require_valid_name("a_b", "x") == "a_b"


def test_sanitize_name_never_ends_on_an_underscore_after_the_cut():
    name = sanitize_name("a" * 62 + "_b")
    assert name == "a" * 62
    assert require_valid_name(name, "x") == name


@pytest.mark.parametrize("name", ["a__b", "_a", "a_"])
def test_a_passed_name_an_earlier_release_could_make_is_left_to_the_server(tmp_path, name):
    duckdb_file = tmp_path / "data.duckdb"
    duckdb_file.write_bytes(b"")
    parquet_file = tmp_path / "t.parquet"
    parquet_file.write_bytes(b"")
    folder = tmp_path / "folder"
    folder.mkdir()
    (folder / "t.parquet").write_bytes(b"")
    # Every shape of target takes it, and so does no target at all.
    for target in (
        str(duckdb_file),
        str(parquet_file),
        str(folder),
        str(tmp_path / "*.parquet"),
        "s3://bucket/lake/",
        None,
    ):
        assert resolve(target, name=name, data_root=tmp_path).name == name


@pytest.mark.parametrize("name", ["9lives", "a b", "a-b", "../x", "a" * 64])
def test_a_passed_name_no_release_could_make_stops_before_anything_is_launched(tmp_path, name):
    with pytest.raises(TargetError, match="--name"):
        resolve(None, name=name, data_root=tmp_path)


def test_a_name_derived_from_a_path_is_still_held_to_the_rule_for_a_new_name(tmp_path, monkeypatch):
    # What sanitize_name returns today always passes; the check is what keeps that true.
    f = tmp_path / "data.duckdb"
    f.write_bytes(b"")
    monkeypatch.setattr("qod_cli.serve_target.sanitize_name", lambda raw: "a__b")
    with pytest.raises(TargetError, match="--name"):
        resolve(str(f), data_root=tmp_path)


def test_composed_db_name_mirrors_the_server():
    # Names.normalizeTenantDbName: prefix unless the suffix already carries it.
    assert composed_db_name("acme", "sales") == "acme_sales"
    assert composed_db_name("acme", "acme_sales") == "acme_sales"
    assert composed_db_name("ACME", "Sales") == "acme_sales"


@pytest.mark.parametrize("tenant, suffix", [("acme", "acme"), ("ACME", "Acme")])
def test_a_db_name_equal_to_the_tenant_is_refused_like_the_server_does(tenant, suffix):
    with pytest.raises(TargetError, match="equal the tenant name"):
        composed_db_name(tenant, suffix)


def test_a_composed_db_name_over_63_chars_is_refused_like_the_server_does():
    # acme_ is 5 characters, so 58 more is the limit.
    assert len(composed_db_name("acme", "a" * 58)) == 63
    with pytest.raises(TargetError, match="63"):
        composed_db_name("acme", "a" * 59)
    # The prefix is not added twice.
    assert composed_db_name("acme", "acme_" + "a" * 58) == "acme_" + "a" * 58


def test_relative_glob_is_absolutized_in_the_view(tmp_path, monkeypatch):
    # The node process runs in a different cwd than the CLI, so a relative glob
    # must be absolutized before it lands in the emitted SQL, not interpolated
    # as typed.
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "a.parquet").write_bytes(b"")
    monkeypatch.chdir(tmp_path)
    t = resolve("d/*.parquet", name="t", data_root=tmp_path)
    assert "'d/*.parquet'" not in t.init_sql
    assert (tmp_path / "d" / "*.parquet").resolve().as_posix() in t.init_sql


def test_local_paths_are_posix_styled(tmp_path):
    # The server rejects backslashes in dataPath (TenantDb.DataPathForbiddenChars);
    # DuckDB and the JVM both accept forward slashes on Windows, so every local
    # path emitted by this module is POSIX-styled.
    f = tmp_path / "sales.duckdb"
    f.write_bytes(b"")
    t = resolve(str(f), data_root=tmp_path)
    assert "\\" not in t.data_path
    for ch in '";':
        assert ch not in t.data_path

    bare = resolve(None, data_root=tmp_path)
    assert "\\" not in bare.data_path
    for ch in '";':
        assert ch not in bare.data_path

    data = tmp_path / "data"
    data.mkdir()
    (data / "orders.parquet").write_bytes(b"")
    directory_target = resolve(str(data), data_root=tmp_path)
    assert "\\" not in directory_target.init_sql


def test_data_path_rejects_server_forbidden_characters(tmp_path):
    # Mirror of the server's TenantDb.DataPathForbiddenChars: a data_path built
    # from a hostile directory name must be refused here, not 400 at the manager.
    odd = tmp_path / "it's data"
    odd.mkdir()
    with pytest.raises(TargetError, match="'"):
        resolve(str(odd), kind="ducklake", name="odd", data_root=tmp_path)


def test_unnameable_directory_entries_are_skipped(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    (data / "---.parquet").write_bytes(b"")
    (data / "good.parquet").write_bytes(b"")
    t = resolve(str(data), data_root=tmp_path)
    assert t.init_sql.count("CREATE OR REPLACE SECURE VIEW") == 1
    assert 'VIEW "good"' in t.init_sql


def test_directory_of_only_unnameable_entries_is_an_error(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    (data / "---.parquet").write_bytes(b"")
    with pytest.raises(TargetError, match="no parquet or csv files"):
        resolve(str(data), data_root=tmp_path)


def test_local_directory_forwards_object_store(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    t = resolve(
        str(data),
        tables=["orders=s3://b/o/**/*.parquet"],
        object_store={"s3_region": "x"},
        data_root=tmp_path,
    )
    assert t.object_store == {"s3_region": "x"}


def test_local_single_file_forwards_object_store(tmp_path):
    f = tmp_path / "events.parquet"
    f.write_bytes(b"")
    t = resolve(str(f), object_store={"s3_region": "x"}, data_root=tmp_path)
    assert t.object_store == {"s3_region": "x"}


def test_glob_target_forwards_object_store(tmp_path):
    (tmp_path / "a.parquet").write_bytes(b"")
    t = resolve(
        str(tmp_path / "*.parquet"), name="stuff", object_store={"s3_region": "x"},
        data_root=tmp_path,
    )
    assert t.object_store == {"s3_region": "x"}


def test_directory_entries_colliding_on_a_view_name_are_an_error(tmp_path):
    # Both stems sanitize to sales_2026: the second CREATE OR REPLACE would hide the first.
    data = tmp_path / "data"
    data.mkdir()
    (data / "sales-2026.csv").write_text("a\n")
    (data / "sales_2026.csv").write_text("a\n")
    with pytest.raises(TargetError, match=r"'sales-2026\.csv' and 'sales_2026\.csv'.*\"sales_2026\""):
        resolve(str(data), data_root=tmp_path)


def test_names_differing_only_in_case_or_extension_collide(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    (data / "Sales.csv").write_text("a\n")
    (data / "sales.parquet").write_bytes(b"")
    with pytest.raises(TargetError, match='"sales"'):
        resolve(str(data), data_root=tmp_path)


def test_a_file_and_a_subdirectory_colliding_on_a_view_name_are_an_error(tmp_path):
    data = tmp_path / "data"
    (data / "orders").mkdir(parents=True)
    (data / "orders" / "part-0.parquet").write_bytes(b"")
    (data / "orders.csv").write_text("a\n")
    with pytest.raises(TargetError, match='"orders"'):
        resolve(str(data), data_root=tmp_path)


def test_table_names_colliding_on_a_view_name_are_an_error(tmp_path):
    with pytest.raises(TargetError, match=r"--table.*'sales-2026' and 'sales_2026'"):
        resolve(
            "s3://bucket/wh/",
            tables=["sales-2026=s3://bucket/a/*.parquet", "sales_2026=s3://bucket/b/*.parquet"],
            data_root=tmp_path,
        )


def test_glob_matching_both_csv_and_parquet_is_an_error(tmp_path):
    (tmp_path / "a.parquet").write_bytes(b"")
    (tmp_path / "b.csv").write_text("a\n")
    with pytest.raises(TargetError, match=r"mixes csv and parquet.*a\.parquet.*b\.csv"):
        resolve(str(tmp_path / "*"), name="stuff", data_root=tmp_path)


def test_glob_matching_files_no_reader_reads_is_an_error(tmp_path):
    # read_parquet over the whole pattern would fail on the node on _SUCCESS.
    (tmp_path / "part-0.parquet").write_bytes(b"")
    (tmp_path / "_SUCCESS").write_bytes(b"")
    with pytest.raises(TargetError, match=r"_SUCCESS.*narrow the pattern"):
        resolve(str(tmp_path / "*"), name="stuff", data_root=tmp_path)


def test_glob_csv_and_tsv_share_a_reader(tmp_path):
    (tmp_path / "a.csv").write_text("a\n")
    (tmp_path / "b.tsv.gz").write_bytes(b"")
    t = resolve(str(tmp_path / "*"), name="stuff", data_root=tmp_path)
    assert "system.main.read_csv(" in t.init_sql


def test_glob_double_star_ignores_matched_directories(tmp_path):
    (tmp_path / "y=2026").mkdir()
    (tmp_path / "y=2026" / "part-0.parquet").write_bytes(b"")
    t = resolve(str(tmp_path / "**"), name="stuff", data_root=tmp_path)
    assert "system.main.read_parquet(" in t.init_sql


def _touch(*paths):
    for p in paths:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"")


@pytest.mark.parametrize("filename, suffix", [("a.PARQUET", ".PARQUET"), ("a.pq", ".pq")])
def test_a_subdirectory_is_served_whatever_its_parquet_suffix(tmp_path, filename, suffix):
    _touch(tmp_path / "data" / "orders" / "y=2026" / filename)
    t = resolve(str(tmp_path / "data"), data_root=tmp_path)
    folder = (tmp_path / "data" / "orders").resolve().as_posix()
    assert t.init_sql == (
        'CREATE OR REPLACE SECURE VIEW "orders" AS SELECT * FROM system.main.read_parquet('
        f"'{folder}/**/*{suffix}', hive_partitioning = true);"
    )


def test_a_subdirectory_of_several_parquet_suffixes_reads_each(tmp_path):
    orders = tmp_path / "data" / "orders"
    _touch(orders / "a.parquet", orders / "b.PARQUET", orders / "c.pq")
    t = resolve(str(tmp_path / "data"), data_root=tmp_path)
    folder = orders.resolve().as_posix()
    assert (
        f"read_parquet(['{folder}/**/*.PARQUET', '{folder}/**/*.parquet', '{folder}/**/*.pq'], "
        "hive_partitioning = true)"
    ) in t.init_sql


def test_a_csv_subdirectory_becomes_a_view(tmp_path):
    orders = tmp_path / "data" / "orders"
    _touch(orders / "y=2025" / "a.csv", orders / "y=2026" / "b.csv.gz")
    t = resolve(str(tmp_path / "data"), data_root=tmp_path)
    folder = orders.resolve().as_posix()
    assert (
        f"read_csv(['{folder}/**/*.csv', '{folder}/**/*.csv.gz'], hive_partitioning = true)"
    ) in t.init_sql


def test_a_subdirectory_mixing_csv_and_parquet_serves_the_parquet_and_warns(tmp_path):
    orders = tmp_path / "data" / "orders"
    _touch(orders / "y=1" / "a.parquet", orders / "sub" / "c.csv", orders / "sub" / "b.TSV")
    t = resolve(str(tmp_path / "data"), data_root=tmp_path)
    assert f"read_parquet('{orders.resolve().as_posix()}/**/*.parquet', " in t.init_sql
    assert "read_csv" not in t.init_sql
    [warning] = t.warnings
    assert 'the view "orders" reads the parquet files' in warning
    assert "leaves out 2 csv file(s), such as 'sub/b.TSV'" in warning


def test_a_csv_beside_the_parquet_does_not_change_the_views(tmp_path):
    # A rerun compares the views: a stray csv must not make it refuse the same directory.
    orders = tmp_path / "data" / "orders"
    _touch(orders / "a.parquet")
    before = resolve(str(tmp_path / "data"), data_root=tmp_path)
    assert before.warnings == ()
    _touch(orders / "README.csv")
    after = resolve(str(tmp_path / "data"), data_root=tmp_path)
    assert after.init_sql == before.init_sql
    assert len(after.warnings) == 1


@pytest.mark.skipif(
    sys.platform == "win32" or getattr(os, "geteuid", lambda: 1)() == 0,
    reason="needs a permission the caller is held to",
)
def test_a_subdirectory_that_cannot_be_entered_is_no_crash(tmp_path):
    orders = tmp_path / "data" / "orders"
    _touch(orders / "a.parquet")
    orders.chmod(0o444)
    try:
        t = resolve(str(tmp_path / "data"), data_root=tmp_path)
    finally:
        orders.chmod(0o755)
    assert 'VIEW "orders"' in t.init_sql
    # The node's glob skips the files of such a folder, so its rows are missing.
    [warning] = t.warnings
    assert f"1 folder(s) cannot be read, such as {orders} (Permission denied)" in warning


@pytest.mark.skipif(
    sys.platform == "win32" or getattr(os, "geteuid", lambda: 1)() == 0,
    reason="needs a permission the caller is held to",
)
def test_a_subdirectory_that_cannot_be_read_is_named(tmp_path):
    data = tmp_path / "data"
    _touch(data / "orders" / "a.parquet", data / "orders" / "y=1" / "b.parquet")
    _touch(data / "regions" / "r.parquet")
    locked = [data / "orders" / "y=1", data / "regions"]
    for folder in locked:
        folder.chmod(0)
    try:
        t = resolve(str(data), data_root=tmp_path)
        with pytest.raises(TargetError, match=r"no parquet or csv files.*b \(Permission denied\)"):
            only = tmp_path / "only"
            (only / "b").mkdir(parents=True)
            (only / "b").chmod(0)
            locked.append(only / "b")
            resolve(str(only), data_root=tmp_path)
    finally:
        for folder in locked:
            folder.chmod(0o755)
    assert 'VIEW "orders"' in t.init_sql
    assert 'VIEW "regions"' not in t.init_sql
    assert [f"such as {f} (" in w for f, w in zip(locked, t.warnings)] == [True, True]


@pytest.mark.parametrize(
    "stray", ["_delta_log/1.checkpoint.parquet", "y=1/_temporary/b.PQ", ".b.parquet"]
)
def test_a_parquet_under_a_hidden_name_is_named_and_does_not_change_the_view(tmp_path, stray):
    # `**` on the node goes into hidden folders, so the view reads it. A rerun compares the views,
    # so a file a tool left there must not make it refuse the same directory.
    orders = tmp_path / "data" / "orders"
    _touch(orders / "a.parquet", orders / "b.pq", orders / "c.PQ")
    before = resolve(str(tmp_path / "data"), data_root=tmp_path)
    assert before.warnings == ()
    _touch(orders / stray)
    after = resolve(str(tmp_path / "data"), data_root=tmp_path)
    assert after.init_sql == before.init_sql
    [warning] = after.warnings
    assert 'the view "orders" also reads 1 parquet file(s)' in warning
    assert f"such as {stray!r}" in warning
    assert "never a _delta_log/" in warning


@pytest.mark.parametrize("data", ["a.csv", "a.parquet"])
def test_a_leftover_the_view_does_not_read_changes_nothing(tmp_path, data):
    # Another format or suffix than the data's: it must not take the view over, nor join it.
    orders = tmp_path / "data" / "orders"
    _touch(orders / data)
    before = resolve(str(tmp_path / "data"), data_root=tmp_path)
    _touch(orders / "_temporary" / "0" / "part.pq")
    after = resolve(str(tmp_path / "data"), data_root=tmp_path)
    assert after.init_sql == before.init_sql
    assert after.warnings == ()


@pytest.mark.parametrize("suffix", ["parquet", "csv"])
def test_a_partition_whose_key_starts_with_an_underscore_is_data(tmp_path, suffix):
    orders = tmp_path / "data" / "orders"
    _touch(orders / "_year=2024" / f"a.{suffix}", orders / f"b.{suffix}")
    t = resolve(str(tmp_path / "data"), data_root=tmp_path)
    assert f"/orders/**/*.{suffix}" in t.init_sql
    assert t.warnings == ()


def test_stray_files_in_a_parquet_subdirectory_are_left_alone(tmp_path):
    orders = tmp_path / "data" / "orders"
    _touch(
        orders / "a.parquet",
        orders / "_SUCCESS",
        orders / "README.md",
        orders / "_delta_log" / "0.json",
        orders / "_stats.csv",
        orders / ".tmp" / "b.csv",
    )
    t = resolve(str(tmp_path / "data"), data_root=tmp_path)
    assert f"read_parquet('{orders.resolve().as_posix()}/**/*.parquet', " in t.init_sql
    assert t.warnings == ()


def test_a_csv_subdirectory_whose_glob_would_read_a_hidden_file_is_an_error(tmp_path):
    # `**` on the node goes into hidden folders, so the copy would double the rows.
    orders = tmp_path / "data" / "orders"
    _touch(orders / "a.csv", orders / ".ipynb_checkpoints" / "a-checkpoint.csv")
    with pytest.raises(TargetError, match=r"\.ipynb_checkpoints/a-checkpoint\.csv"):
        resolve(str(tmp_path / "data"), data_root=tmp_path)


def test_a_subdirectory_with_no_data_is_still_skipped(tmp_path):
    data = tmp_path / "data"
    _touch(data / "a.parquet", data / "docs" / "README.md", data / "tmp" / "_x.csv")
    t = resolve(str(data), data_root=tmp_path)
    assert t.init_sql.count("CREATE OR REPLACE SECURE VIEW") == 1


@pytest.mark.parametrize(
    "pattern, name",
    [
        ("lake/sales_*.parquet", "sales"),
        ("lake/sales-2026-*.csv.gz", "sales_2026"),
        ("lake/*.parquet", "lake"),
        ("lake/orders/**/*.parquet", "orders"),
        ("lake/orders/y=*/*.parquet", "orders"),
        ("lake/orders/y=*/part-?.parquet", "part"),
        ("lake/[ab].parquet", "lake"),
    ],
)
def test_an_unnamed_glob_is_named_after_its_pattern(tmp_path, pattern, name):
    lake = tmp_path / "lake"
    _touch(
        lake / "sales_1.parquet", lake / "sales-2026-01.csv.gz", lake / "a.parquet",
        lake / "orders" / "y=1" / "part-0.parquet",
    )
    t = resolve(str(tmp_path / pattern), data_root=tmp_path)
    assert t.name == name
    assert f'VIEW "{name}"' in t.init_sql


def test_a_glob_keeps_its_name_when_the_files_change(tmp_path):
    _touch(tmp_path / "lake" / "sales_2.parquet")
    pattern = str(tmp_path / "lake" / "sales_*.parquet")
    before = resolve(pattern, data_root=tmp_path).name
    _touch(tmp_path / "lake" / "sales_1.parquet")
    assert resolve(pattern, data_root=tmp_path).name == before


@pytest.mark.skipif(sys.platform == "win32", reason="a symlink needs a privilege on Windows")
def test_a_glob_through_a_symlink_keeps_the_name_of_the_link(tmp_path):
    for month in ("2026-01", "2026-02"):
        (tmp_path / month).mkdir()
        (tmp_path / month / "a.parquet").write_bytes(b"")
    link = tmp_path / "current"
    for month in ("2026-01", "2026-02"):
        link.unlink(missing_ok=True)
        link.symlink_to(tmp_path / month)
        t = resolve(str(link / "*.parquet"), data_root=tmp_path)
        assert t.name == "current"
        assert f"/{month}/*.parquet" in t.init_sql


def test_a_relative_glob_is_named_after_the_folder_it_runs_in(tmp_path, monkeypatch):
    _touch(tmp_path / "lake" / "a.parquet")
    monkeypatch.chdir(tmp_path / "lake")
    assert resolve("*.parquet", data_root=tmp_path).name == "lake"


def test_an_existing_path_with_brackets_is_a_path(tmp_path):
    folder = tmp_path / "data[1]"
    _touch(folder / "sales[2026].parquet", folder / "lake.duckdb", folder / "orders[eu]" / "a.pq")
    escaped = f"{tmp_path.resolve().as_posix()}/data[[]1]"

    t = resolve(str(folder / "sales[2026].parquet"), data_root=tmp_path)
    assert t.name == "sales_2026"
    assert f"read_parquet('{escaped}/sales[[]2026].parquet')" in t.init_sql

    t = resolve(str(folder), data_root=tmp_path)
    assert t.name == "data_1"
    assert f"'{escaped}/sales[[]2026].parquet'" in t.init_sql
    assert f"'{escaped}/orders[[]eu]/**/*.pq'" in t.init_sql

    # dataPath is attached, not globbed: it keeps the path as it is.
    t = resolve(str(folder / "lake.duckdb"), data_root=tmp_path)
    assert t.kind == "duckdb-file"
    assert t.data_path == (folder / "lake.duckdb").resolve().as_posix()
    t = resolve(str(folder), kind="ducklake", data_root=tmp_path)
    assert t.data_path == folder.resolve().as_posix()


def test_a_glob_inside_a_folder_with_brackets(tmp_path, monkeypatch):
    folder = tmp_path / "data[1]"
    _touch(folder / "a.parquet")
    expected = f"'{tmp_path.resolve().as_posix()}/data[[]1]/*.parquet'"
    t = resolve(str(folder / "*.parquet"), data_root=tmp_path)
    assert expected in t.init_sql
    assert t.name == "data_1"
    monkeypatch.chdir(folder)
    assert expected in resolve("*.parquet", data_root=tmp_path).init_sql


def test_a_glob_that_goes_nowhere_is_an_error(tmp_path):
    for pattern in ("*/..", "*/"):
        with pytest.raises(TargetError, match="matched no"):
            resolve(str(tmp_path) + "/" + pattern, data_root=tmp_path)


def test_a_glob_before_dot_dot_is_no_path_on_windows(tmp_path, monkeypatch):
    # Windows takes the `..` away before it looks, so `*/..` exists there.
    real = os.path.exists
    monkeypatch.setattr(os.path, "exists", lambda p: real(os.path.normpath(p)))
    with pytest.raises(TargetError, match="matched no"):
        resolve(str(tmp_path) + "/*/..", data_root=tmp_path)


def test_brackets_that_name_no_file_are_still_a_pattern(tmp_path):
    _touch(tmp_path / "f1.parquet", tmp_path / "f2.parquet")
    t = resolve(str(tmp_path / "f[12].parquet"), data_root=tmp_path)
    assert "/f[12].parquet'" in t.init_sql
    assert "2 file(s) matched" in t.description


@pytest.mark.skipif(shutil.which("duckdb") is None, reason="needs the duckdb CLI")
def test_duckdb_reads_the_files_the_target_named(tmp_path):
    def duckdb(sql):
        out = subprocess.run(
            ["duckdb", "-csv", "-noheader", "-c", sql],
            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60,
        )
        assert out.returncode == 0, out.stderr
        return sorted(row[0] for row in csv.reader(io.StringIO(out.stdout)))

    def rows(target, view):
        # SECURE needs a recent DuckDB; what is read does not depend on it.
        init = resolve(str(target), data_root=tmp_path).init_sql.replace("SECURE VIEW", "VIEW")
        return duckdb(f'{init} SELECT f FROM "{view}";')

    data = tmp_path / "data[1]"
    files = {
        "one[1].parquet": "literal",
        "one1.parquet": "decoy",
        "orders/y=1/a.parquet": "a",
        "orders/y=1/b.PARQUET": "b",
        "orders/y=2/c.pq": "c",
        "events/y=1/d.csv": "d",
        "events/y=2/e.TSV": "e",
    }
    for path, value in files.items():
        f = data / path
        f.parent.mkdir(parents=True, exist_ok=True)
        fmt = "parquet" if f.suffix.lower() in (".parquet", ".pq") else "csv"
        duckdb(f"COPY (SELECT '{value}' AS f) TO '{f.as_posix()}' (FORMAT {fmt})")

    assert rows(data, "one_1") == ["literal"]
    assert rows(data / "one[1].parquet", "one_1") == ["literal"]
    assert rows(data, "orders") == ["a", "b", "c"]
    assert rows(data, "events") == ["d", "e"]
    assert rows(data / "orders" / "**" / "*.parquet", "orders") == ["a"]
