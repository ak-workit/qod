#pragma once

#include "duckdb/main/config.hpp"
#include "duckdb/main/database.hpp"
#include "options.hpp"

namespace qod {

//! Writes allow_community_extensions, allow_unsigned_extensions and autoinstall_known_extensions
//! into `config` from `policy`, all three always (DuckDB's own defaults turn community extensions and
//! autoinstall on). Call it before the database opens: only then does DuckDB accept turning an
//! allow_* setting on.
void ApplyExtensionPolicy(duckdb::DBConfig &config, const ExtensionPolicy &policy);

//! Writes enable_external_file_cache and enable_http_metadata_cache false into `config` (spec
//! decision 23): both caches serve every connection of the node by path, so a session could read
//! bytes another user's keys fetched. Call it before the database opens.
void ApplyCachePolicy(duckdb::DBConfig &config);

//! The value of table_function_identifier_conversion on every node.
constexpr const char *kIdentifierConversion = "DISABLE_IMPLICIT_STRING";

//! Writes table_function_identifier_conversion = DISABLE_IMPLICIT_STRING into `config`
//! (GHSA-5px6-7m8w-p99q). DuckDB 2.0's deprecated default turns a bare identifier that names no
//! column, in a table function's arguments, into a string, after the binder's check that a TABLE
//! parameter is a subquery: `summary(no_such_table)` then binds with no input and returns NULL rows
//! without end, which any SQL user could start without reading a table. Turned off, such an argument
//! is a binder error asking for a string literal. The setting is superuser-class, so only a superuser
//! turns it back on. DuckDB marks the setting itself deprecated: once a pin bump removes it, this
//! fails at open and goes, the conversion going with it. Call it before the database opens.
void ApplyIdentifierConversionPolicy(duckdb::DBConfig &config);

//! The optimizer every node runs without (CONTRACT Addendum 4 item 32 A).
constexpr const char *kDisabledOptimizer = "remote_pushdown";

//! Writes disabled_optimizers = remote_pushdown into `config`. With a remote catalog attached (a
//! Postgres one, or a DuckLake catalog's metadata on Postgres), DuckDB's RemotePushdownOptimizer folds
//! every constant subtree of a statement to its value before the binder runs
//! (Optimizer::OptimizeStatement, optimizer.cpp:216-227), so the calls it evaluates reach no plan the
//! describer reads. Call it before the database opens.
void ApplyOptimizerPolicy(duckdb::DBConfig &config);

//! `current` (a disabled_optimizers value, comma separated) with kDisabledOptimizer added when it is
//! missing; empty when it is there already.
std::string WithDisabledOptimizer(const std::string &current);

//! quack_prepare_inline_rows on every node: one vector of rows. quack gathers the first answer to a
//! statement until it holds this many rows, however wide they are (24,576 by default: 240 MB of 10 KB
//! rows), and the manager holds each answer in memory. Every later answer is one part, which quack
//! closes at quack_target_batch_bytes (32 MiB).
constexpr uint64_t kFirstAnswerRows = 2048;

//! Registers on `config`, before the database opens, the callback that sets quack_prepare_inline_rows to
//! kFirstAnswerRows as quack loads, whether qod-node or a trusted init statement loads it. What a
//! trusted init statement sets after that stays.
void RegisterFirstAnswerPolicy(duckdb::DBConfig &config);

//! The settings httpfs fills from the environment (AWS_*, DUCKDB_S3_*) when it loads, null-terminated.
extern const char *const kS3EnvironmentSettings[];

//! Resets each of kS3EnvironmentSettings to httpfs's own default (none for the identity, region,
//! endpoint and KMS key; true for s3_use_ssl, false for s3_requester_pays), so what the node's
//! environment carries neither signs a request nor reaches current_setting(). A setting httpfs has
//! not registered is skipped.
void ResetS3EnvironmentDefaults(duckdb::DatabaseInstance &db);

//! Registers on `config`, before the database opens, the callback that runs
//! ResetS3EnvironmentDefaults each time httpfs loads (its autoload on first use, a user credential
//! secret's included, or a superuser's LOAD) and turns aws_default_credentials off each time the aws
//! extension loads: that extension would otherwise sign every otherwise unmatched s3:// URL with the
//! instance's credential chain.
void RegisterS3EnvironmentGuard(duckdb::DBConfig &config);

} // namespace qod
