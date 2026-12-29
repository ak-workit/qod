CREATE VIEW v_count AS SELECT (SELECT count(*) FROM duckdb_views()) AS n;
