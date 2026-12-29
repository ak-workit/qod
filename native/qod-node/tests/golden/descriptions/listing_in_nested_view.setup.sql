CREATE VIEW v_cols AS SELECT column_name, comment FROM duckdb_columns();
CREATE VIEW v_cols_outer AS SELECT * FROM v_cols;
