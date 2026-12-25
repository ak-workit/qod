// The grant check of a statement that does not bind: a principal without a grant on a table gets the same
// refusal whether the column it names exists or not, and no binder error quotes the table's columns.

#include "authz.hpp"
#include "decide_client.hpp"
#include "duckdb.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/client_context_state.hpp"
#include "init_runner.hpp"
#include "json.hpp"
#include "node_hooks.hpp"
#include "test_handles.hpp"

#include <iostream>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace {

int failures = 0;

void Fail(const std::string &what) {
	std::cerr << "FAIL: " << what << std::endl;
	failures++;
}

struct FakeQuackSession : public duckdb::ClientContextState {};

int64_t now_ms = 1761200000000;

std::vector<std::string> decided;
bool unavailable = false;
bool dry_run = false;

//! The stand-in manager: tina holds no grant on a table or view whose name starts with "secret", and no
//! write grant on "readonly".
qod::DecideResult Judge(const qod::DecideCall &call) {
	decided.push_back(call.description);
	qod::DecideResult result;
	if (unavailable) {
		result.status = qod::DecideResult::Status::Unavailable;
		result.reason = "authorization unavailable";
		result.retryable = true;
		return result;
	}
	std::set<std::string> missing;
	auto description = qod::ParseJson(call.description);
	for (auto &object : description.Get("objects", qod::JsonValue::Kind::ARRAY).array) {
		auto text = [&](const char *key) {
			return object.Get(key, qod::JsonValue::Kind::STRING).string;
		};
		auto name = text("name");
		auto access = text("access");
		if (name.rfind("secret", 0) == 0 || (name == "readonly" && access != "read")) {
			missing.insert(text("catalog") + "." + text("schema") + "." + name + ":" + access);
		}
	}
	if (missing.empty() && !dry_run) {
		result.status = qod::DecideResult::Status::Allow;
		result.has_verdict = true;
		result.verdict.expires_at = now_ms + 60000;
		return result;
	}
	std::string names;
	for (auto &each : missing) {
		names += (names.empty() ? "" : ", ") + each;
	}
	result.status = qod::DecideResult::Status::Refuse;
	result.reason = dry_run ? "dry run" : "user:tina lacks grants on " + names;
	result.retryable = dry_run;
	return result;
}

std::string Run(duckdb::Connection &con, const std::string &sql) {
	auto result = con.Query(sql);
	if (result->HasError()) {
		return result->GetError();
	}
	return "ok";
}

std::string Handle(const std::string &principal_id, bool superuser = false) {
	qod_test::MintSpec spec;
	spec.principal_id = principal_id;
	spec.exp = now_ms + 60000;
	spec.superuser = superuser;
	return qod_test::Prelude(qod_test::MintWith(spec));
}

bool Contains(const std::string &text, const std::string &part) {
	return text.find(part) != std::string::npos;
}

} // namespace

int main() {
	duckdb::DuckDB db(nullptr);
	auto authz = std::make_shared<qod::NodeAuthz>(qod_test::kNode, qod_test::kKey, [] { return now_ms; });
	qod::RegisterNodeAuthz(*db.instance, authz, Judge);
	duckdb::Connection internal(db);
	for (auto sql : {"CREATE TABLE secret (ssn VARCHAR, salary INTEGER, box STRUCT(pin INTEGER))",
	                 "CREATE TABLE mine (id INTEGER, name VARCHAR)", "CREATE TABLE readonly (id INTEGER)",
	                 "CREATE VIEW plain AS SELECT * FROM memory.main.secret",
	                 "CREATE VIEW v_mine AS SELECT * FROM memory.main.mine",
	                 "CREATE SECURE VIEW secret_secure AS SELECT ssn FROM memory.main.secret",
	                 "CREATE SCHEMA other", "CREATE TABLE other.secret_key (id INTEGER PRIMARY KEY, code INTEGER)",
	                 "CREATE TABLE other.target (a INTEGER)", "CREATE TABLE other.twin (x INTEGER)",
	                 "CREATE TABLE twin (y INTEGER)",
	                 "CREATE SECURE VIEW shared AS SELECT ssn AS masked FROM memory.main.secret"}) {
		qod::RunStrict(internal, sql, "setup");
	}

	duckdb::Connection tina(db);
	tina.context->registered_state->Insert(qod::kQuackSessionKey, duckdb::make_shared_ptr<FakeQuackSession>());
	auto run = [&](const std::string &sql) {
		qod::RunStrict(tina, Handle("u-tina"), "prelude");
		return Run(tina, sql);
	};

	//! `existing` and `missing` differ only in a column name: both get `refusal`.
	auto alike = [&](const std::string &existing, const std::string &missing, const std::string &accesses) {
		const std::string wanted = "Permission Error: QoD: user:tina lacks grants on " + accesses;
		for (auto &sql : {existing, missing}) {
			auto got = run(sql);
			if (got != wanted) {
				Fail(sql + ": expected \"" + wanted + "\", got \"" + got + "\"");
			}
		}
	};
	const std::string read = "memory.main.secret:read";
	alike("SELECT salary FROM secret", "SELECT nope FROM secret", read);
	alike("SELECT secret.salary FROM secret", "SELECT secret.nope FROM secret", read);
	alike("SELECT 1 FROM secret WHERE salary = 1", "SELECT 1 FROM secret WHERE nope = 1", read);
	alike("SELECT 1 FROM secret ORDER BY salary", "SELECT 1 FROM secret ORDER BY nope", read);
	alike("SELECT count(*) FROM secret GROUP BY salary", "SELECT count(*) FROM secret GROUP BY nope", read);
	alike("SELECT count(*) FROM secret HAVING max(salary) > 1", "SELECT count(*) FROM secret HAVING max(nope) > 1",
	      read);
	alike("SELECT s.salary FROM mine, secret s", "SELECT s.nope FROM mine, secret s", read);
	alike("SELECT 1 FROM mine JOIN secret s ON s.salary = mine.id", "SELECT 1 FROM mine JOIN secret s ON s.nope = mine.id",
	      read);
	alike("SELECT (SELECT max(salary) FROM secret) FROM mine", "SELECT (SELECT max(nope) FROM secret) FROM mine", read);
	alike("SELECT * FROM mine WHERE id IN (SELECT salary FROM secret)",
	      "SELECT * FROM mine WHERE id IN (SELECT nope FROM secret)", read);
	alike("WITH c AS (SELECT salary FROM secret) SELECT * FROM c", "WITH c AS (SELECT nope FROM secret) SELECT * FROM c",
	      read);
	alike("WITH secret AS (SELECT * FROM secret) SELECT salary FROM secret",
	      "WITH secret AS (SELECT * FROM secret) SELECT nope FROM secret", read);
	alike("SELECT box.pin FROM secret", "SELECT box.nope FROM secret", read);
	alike("SELECT salary + 1 FROM secret", "SELECT upper(salary) FROM secret", read);
	alike("SELECT salary FROM query_table('secret')", "SELECT nope FROM query_table('secret')", read);
	alike("SELECT * FROM query('SELECT salary FROM secret')", "SELECT * FROM query('SELECT nope FROM secret')", read);
	alike("SELECT salary FROM plain", "SELECT nope FROM plain", read);
	alike("SELECT ssn FROM secret_secure", "SELECT nope FROM secret_secure", "memory.main.secret_secure:read");
	alike("INSERT INTO secret (salary) VALUES (1)", "INSERT INTO secret (nope) VALUES (1)",
	      "memory.main.secret:insert");
	alike("INSERT INTO secret (salary) VALUES (1) RETURNING salary", "INSERT INTO secret (salary) VALUES (1) RETURNING nope",
	      "memory.main.secret:insert, memory.main.secret:read");
	alike("UPDATE secret SET salary = 1", "UPDATE secret SET nope = 1",
	      "memory.main.secret:read, memory.main.secret:update");
	alike("DELETE FROM secret WHERE salary = 1", "DELETE FROM secret WHERE nope = 1",
	      "memory.main.secret:delete, memory.main.secret:read");
	const std::string merge = "MERGE INTO secret USING (SELECT 1 AS k) s ON secret.";
	alike(merge + "salary = s.k WHEN MATCHED THEN DELETE", merge + "nope = s.k WHEN MATCHED THEN DELETE",
	      "memory.main.secret:delete, memory.main.secret:read");
	alike("WITH secret AS (SELECT 1 AS k) " + merge + "salary = s.k WHEN MATCHED THEN DELETE",
	      "WITH secret AS (SELECT 1 AS k) " + merge + "nope = s.k WHEN MATCHED THEN DELETE",
	      "memory.main.secret:delete, memory.main.secret:read");
	alike("EXPLAIN SELECT salary FROM secret", "EXPLAIN SELECT nope FROM secret", read);
	alike("PREPARE p AS SELECT salary FROM secret", "PREPARE p AS SELECT nope FROM secret", read);
	alike("CREATE TABLE copy1 AS SELECT salary FROM secret", "CREATE TABLE copy1 AS SELECT nope FROM secret", read);
	{
		auto got = run("CREATE VIEW w AS SELECT nope FROM secret");
		if (got != "Permission Error: QoD: user:tina lacks grants on " + read) {
			Fail("CREATE VIEW over secret: " + got);
		}
	}
	alike("ALTER TABLE secret DROP COLUMN salary", "ALTER TABLE secret DROP COLUMN nope", "memory.main.secret:alter");
	{
		auto got = run("CREATE INDEX i ON secret (nope)");
		if (got != "Permission Error: QoD: user:tina lacks grants on memory.main.secret:alter") {
			Fail("CREATE INDEX on secret: " + got);
		}
		got = run("ANALYZE secret (nope)");
		if (got != "Permission Error: QoD: user:tina lacks grants on " + read) {
			Fail("ANALYZE secret: " + got);
		}
	}
	{
		auto got = run("CREATE TABLE child (a INTEGER REFERENCES other.secret_key (nope))");
		if (got != "Permission Error: QoD: user:tina lacks grants on memory.other.secret_key:alter") {
			Fail("a foreign key to other.secret_key: " + got);
		}
	}
	// A name in SET that is another table on the updated table's own path: which one failed is unknown.
	{
		auto got = run("UPDATE other.target SET a = (SELECT nope FROM twin)");
		if (!Contains(got, "could not be checked against your grants") || Contains(got, "Candidate")) {
			Fail("a SET whose table is ambiguous: " + got);
		}
	}
	// The path the Flight SQL prepare takes through quack, and DuckDB's own prepare.
	alike("SELECT * FROM (SELECT salary FROM secret) AS _qod_probe LIMIT 0",
	      "SELECT * FROM (SELECT nope FROM secret) AS _qod_probe LIMIT 0", read);
	{
		qod::RunStrict(tina, Handle("u-tina"), "prelude");
		auto prepared = tina.Prepare("SELECT nope FROM secret");
		if (!prepared->HasError() || !Contains(prepared->GetError(), "lacks grants on " + read) ||
		    Contains(prepared->GetError(), "salary")) {
			Fail("Connection::Prepare of a missing column: " + (prepared->HasError() ? prepared->GetError() : "ok"));
		}
	}

	// A refusal the node makes by itself once the statement is bound (a secure view while the session holds a
	// variable) does not say that the column exists. A principal allowed the tables still reads it.
	{
		const std::string masked = ", (SELECT max(masked) FROM shared) FROM ";
		if (run("SET VARIABLE x = 1") != "ok") {
			Fail("tina sets a variable");
		}
		alike("SELECT salary" + masked + "secret", "SELECT nope" + masked + "secret", read);
		auto got = run("SELECT id" + masked + "mine");
		if (!Contains(got, "while the session holds variables")) {
			Fail("the node's own refusal on tables tina may read: " + got);
		}
		if (run("RESET VARIABLE x") != "ok") {
			Fail("tina resets the variable");
		}
	}

	// A principal allowed the tables it names keeps DuckDB's own error.
	for (auto sql : {"SELECT nme FROM mine", "SELECT nme FROM v_mine",
	                 "WITH secret AS (SELECT 1 AS a) SELECT nme FROM secret",
	                 "WITH RECURSIVE secret(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM secret WHERE n < 2) "
	                 "SELECT nme FROM secret",
	                 "SELECT nme FROM shared", "UPDATE mine SET nme = 'a'"}) {
		auto got = run(sql);
		if (got.rfind("Binder Error", 0) != 0) {
			Fail(std::string(sql) + ": expected the binder's error, got \"" + got + "\"");
		}
	}
	auto typo = run("UPDATE readonly SET nme = 1");
	if (!Contains(typo, "lacks grants on memory.main.readonly:update")) {
		Fail("a typo in an UPDATE without the write grant: " + typo);
	}

	// A statement that names no table that exists is not asked about.
	auto asked = decided.size();
	for (auto sql : {"SELECT * FROM nothing_here", "SELEC 1", "SELECT nope"}) {
		auto got = run(sql);
		if (Contains(got, "QoD:") || got == "ok") {
			Fail(std::string(sql) + ": " + got);
		}
	}
	if (decided.size() != asked) {
		Fail("a statement naming no table asked for a verdict");
	}

	// One decision when a statement binds, one when it does not.
	asked = decided.size();
	if (run("SELECT id FROM mine") != "ok" || decided.size() != asked + 1) {
		Fail("a statement that binds asks once");
	}
	asked = decided.size();
	run("SELECT nme FROM mine");
	if (decided.size() != asked + 1 || !Contains(decided.back(), "\"statement\":\"UNBOUND\"")) {
		Fail("a statement that does not bind asks once");
	}
	// The manager's refusal of the check is not one the node made alone.
	auto local = authz->Stats().local_refusals.load();
	run("SELECT nope FROM secret");
	if (authz->Stats().local_refusals.load() != local) {
		Fail("a refused check counted as a local refusal");
	}

	unavailable = true;
	auto got = run("SELECT nope FROM secret");
	if (!Contains(got, "QoD: authorization unavailable, retry") || Contains(got, "salary")) {
		Fail("the check while the manager is away: " + got);
	}
	// A plan the manager gave no verdict on is asked about once: its caller waits for one timeout.
	asked = decided.size();
	got = run("SELECT salary FROM secret");
	if (!Contains(got, "QoD: authorization unavailable, retry") || decided.size() != asked + 1) {
		Fail("a plan while the manager is away: " + got);
	}
	unavailable = false;

	// A dry run's refusals are retryable: the binder's error stands, as before.
	dry_run = true;
	got = run("SELECT nme FROM mine");
	if (got.rfind("Binder Error", 0) != 0) {
		Fail("a dry run of a statement that does not bind: " + got);
	}
	asked = decided.size();
	got = run("SELECT id FROM mine");
	if (!Contains(got, "QoD: dry run") || decided.size() != asked + 1) {
		Fail("a dry run of a plan: " + got);
	}
	dry_run = false;

	// A write to a read-only catalog is refused without a verdict, whether it binds or not.
	{
		qod_test::MintSpec spec;
		spec.principal_id = "u-tina";
		spec.exp = now_ms + 60000;
		spec.read_only = {"memory"};
		duckdb::Connection reader(db);
		reader.context->registered_state->Insert(qod::kQuackSessionKey, duckdb::make_shared_ptr<FakeQuackSession>());
		qod::RunStrict(reader, qod_test::Prelude(qod_test::MintWith(spec)), "prelude");
		auto before = decided.size();
		for (auto sql : {"UPDATE secret SET salary = 1", "UPDATE secret SET nope = 1",
		                 "INSERT INTO secret (salary) VALUES (1)", "INSERT INTO secret (nope) VALUES (1)",
		                 "CREATE TABLE copy2 AS SELECT salary FROM secret", "CREATE TABLE copy2 AS SELECT nope FROM secret"}) {
			auto refused = Run(reader, sql);
			if (refused != "Permission Error: QoD: catalog memory is read-only") {
				Fail(std::string(sql) + " on a read-only catalog: " + refused);
			}
		}
		if (decided.size() != before) {
			Fail("a write to a read-only catalog asked for a verdict");
		}
	}

	// A superuser is never asked about.
	duckdb::Connection root(db);
	root.context->registered_state->Insert(qod::kQuackSessionKey, duckdb::make_shared_ptr<FakeQuackSession>());
	qod::RunStrict(root, Handle("u-root", true), "prelude");
	asked = decided.size();
	got = Run(root, "SELECT nope FROM secret");
	if (got.rfind("Binder Error", 0) != 0 || decided.size() != asked) {
		Fail("a superuser's missing column: " + got);
	}
	return failures == 0 ? 0 : 1;
}
