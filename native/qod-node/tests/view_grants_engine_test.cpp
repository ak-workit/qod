// Creating a view needs what running its query needs, and stores each table it reads under its schema: DuckDB
// lists a view's columns by binding its query again, whatever the reader may read, so a view over a table its
// creator has no grant on would list that table's columns.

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
int decisions = 0;

//! The stand-in manager: wanda holds no grant on a table or view of main whose name starts with "secret", and
//! every grant elsewhere.
qod::DecideResult Judge(const qod::DecideCall &call) {
	decisions++;
	qod::DecideResult result;
	std::set<std::string> missing;
	auto description = qod::ParseJson(call.description);
	for (auto &object : description.Get("objects", qod::JsonValue::Kind::ARRAY).array) {
		auto text = [&](const char *key) {
			return object.Get(key, qod::JsonValue::Kind::STRING).string;
		};
		if (text("schema") == "main" && text("name").rfind("secret", 0) == 0) {
			missing.insert(text("catalog") + "." + text("schema") + "." + text("name") + ":" + text("access"));
		}
	}
	if (missing.empty()) {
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
	result.reason = "user:wanda lacks grants on " + names;
	return result;
}

std::string Run(duckdb::Connection &con, const std::string &sql) {
	auto result = con.Query(sql);
	return result->HasError() ? result->GetError() : "ok";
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
	for (auto sql : {"CREATE TABLE secret (ssn VARCHAR, salary INTEGER)", "CREATE TABLE mine (id INTEGER, name VARCHAR)",
	                 "CREATE TABLE twin (y INTEGER)", "CREATE SCHEMA pen", "CREATE TABLE pen.twin (x INTEGER)",
	                 "CREATE VIEW pen.plain AS SELECT * FROM memory.main.secret",
	                 "CREATE SECURE VIEW secret_secure AS SELECT ssn FROM memory.main.secret",
	                 "CREATE VIEW pen.standing AS SELECT 1 AS one"}) {
		qod::RunStrict(internal, sql, "setup");
	}
	duckdb::Connection wanda(db);
	wanda.context->registered_state->Insert(qod::kQuackSessionKey, duckdb::make_shared_ptr<FakeQuackSession>());
	auto run = [&](const std::string &sql) {
		qod::RunStrict(wanda, Handle("u-wanda"), "prelude");
		return Run(wanda, sql);
	};
	auto value = [&](const std::string &sql) {
		auto result = internal.Query(sql);
		if (result->HasError()) {
			return result->GetError();
		}
		auto chunk = result->Fetch();
		return !chunk || chunk->size() == 0 ? std::string("no row") : chunk->GetValue(0, 0).ToString();
	};
	auto stored = [&](const std::string &name) {
		return value("SELECT sql FROM duckdb_views() WHERE view_name = '" + name + "'");
	};

	// ---- a view over a table its creator has no grant on
	const std::string read = "Permission Error: QoD: user:wanda lacks grants on memory.main.secret:read";
	for (std::string sql :
	     {"CREATE VIEW pen.w AS SELECT * FROM memory.main.secret", "CREATE VIEW pen.w AS SELECT * FROM secret",
	      "CREATE VIEW pen.w AS SELECT salary FROM main.secret", "CREATE VIEW pen.w AS SELECT nope FROM main.secret",
	      "CREATE VIEW pen.w (a, b) AS SELECT * FROM secret", "CREATE OR REPLACE VIEW pen.standing AS SELECT * FROM secret",
	      "CREATE TEMP VIEW w AS SELECT * FROM secret", "CREATE VIEW IF NOT EXISTS pen.w AS SELECT * FROM secret",
	      // It exists now, but it may be gone when the statement runs.
	      "CREATE VIEW IF NOT EXISTS pen.standing AS SELECT * FROM secret",
	      "CREATE VIEW pen.w WITH (DEFER_BINDING) AS SELECT * FROM secret",
	      "CREATE VIEW pen.w WITH (DEFER_BINDING) AS SELECT nope FROM secret",
	      "CREATE VIEW pen.w AS SELECT * FROM pen.plain",
	      "CREATE VIEW pen.w AS WITH c AS (SELECT * FROM secret) SELECT * FROM c",
	      "CREATE VIEW pen.w AS WITH secret AS (SELECT * FROM secret) SELECT * FROM secret",
	      "CREATE VIEW pen.w AS SELECT id FROM mine WHERE id IN (SELECT salary FROM secret)",
	      "CREATE VIEW pen.w AS SELECT (SELECT max(salary) FROM secret) AS m FROM mine",
	      "CREATE VIEW pen.w AS SELECT id FROM mine UNION ALL SELECT salary FROM secret",
	      "CREATE VIEW pen.w AS SELECT * FROM query('SELECT * FROM main.secret')",
	      "CREATE VIEW pen.w AS SELECT * FROM query_table('main.secret')",
	      "EXPLAIN CREATE VIEW pen.w AS SELECT * FROM secret"}) {
		auto got = run(sql);
		if (got != read) {
			Fail(sql + ": expected \"" + read + "\", got \"" + got + "\"");
		}
	}
	{
		auto got = run("CREATE VIEW pen.w AS SELECT * FROM main.secret_secure");
		if (got != "Permission Error: QoD: user:wanda lacks grants on memory.main.secret_secure:read") {
			Fail("a view over a secure view: " + got);
		}
	}
	if (stored("w") != "no row" || !Contains(stored("standing"), "SELECT 1")) {
		Fail("a refused view was made: " + stored("w") + " " + stored("standing"));
	}

	// ---- a view over what its creator may read: made, and its tables stored under their schema
	struct Case {
		std::string query;
		std::string wanted;
	};
	for (auto &each : std::vector<Case> {
	         {"SELECT * FROM twin", "FROM pen.twin"},
	         {"SELECT * FROM mine", "FROM main.mine"},
	         {"SELECT * FROM memory.main.twin", "FROM main.twin"},
	         {"SELECT mine.id, m.name FROM mine, mine AS m", "main.mine AS m"},
	         {"SELECT * FROM twin JOIN main.twin AS o ON twin.x = o.y", "pen.twin"},
	         {"SELECT id FROM mine WHERE id IN (SELECT x FROM twin)", "FROM pen.twin"},
	         {"SELECT (SELECT max(x) FROM twin) AS m FROM mine", "FROM pen.twin"},
	         {"SELECT * FROM (SELECT x FROM twin) s", "FROM pen.twin"},
	         {"SELECT id FROM mine UNION ALL SELECT x FROM twin", "FROM pen.twin"},
	         {"WITH c AS (SELECT x FROM twin) SELECT * FROM c", "SELECT * FROM c"},
	         {"WITH twin AS (SELECT 7 AS seven) SELECT seven FROM twin", "SELECT seven FROM twin"},
	         {"WITH twin AS (SELECT x FROM twin) SELECT twin.x FROM twin", "FROM pen.twin"},
	         {"WITH RECURSIVE twin(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM twin WHERE n < 3) SELECT n FROM twin",
	          "SELECT n FROM twin"},
	         {"SELECT * FROM query('SELECT x FROM pen.twin')", "pen.twin"},
	         {"SELECT * FROM range(3)", "\"range\"(3)"}}) {
		auto got = run("CREATE OR REPLACE VIEW pen.v AS " + each.query);
		auto sql = stored("v");
		if (got != "ok" || !Contains(sql, each.wanted)) {
			Fail(each.query + ": " + got + ", stored as " + sql);
		}
		got = value("SELECT count(*) FROM pen.v");
		if (Contains(got, "Error")) {
			Fail("reading a view of " + each.query + ": " + got);
		}
	}
	if (run("CREATE TEMP VIEW tv AS SELECT * FROM mine") != "ok" || run("SELECT id FROM tv") != "ok") {
		Fail("a temporary view over a table wanda may read");
	}
	// A CTE of a table's name is not that table.
	if (run("CREATE OR REPLACE VIEW pen.v AS WITH twin AS (SELECT 7 AS seven) SELECT seven FROM twin") != "ok" ||
	    value("SELECT seven FROM pen.v") != "7") {
		Fail("a CTE named as a table: " + value("SELECT seven FROM pen.v"));
	}

	// ---- a decoy of the table's name, dropped once the view is made
	for (std::string sql : {"CREATE TABLE pen.secret (decoy INTEGER)", "CREATE VIEW pen.d AS SELECT * FROM secret",
	                        "CREATE VIEW pen.dd WITH (DEFER_BINDING) AS SELECT * FROM secret", "DROP TABLE pen.secret"}) {
		auto got = run(sql);
		if (got != "ok") {
			Fail(sql + ": " + got);
		}
	}
	for (std::string name : {"d", "dd"}) {
		auto got = value("SELECT * FROM pen." + name);
		if (!Contains(stored(name), "pen.\"secret\"") || !Contains(got, "does not exist")) {
			Fail("the view of a dropped decoy: " + stored(name) + " answers " + got);
		}
	}

	// ---- a table the node cannot give its schema is refused, naming the way out
	for (std::string sql : {"CREATE VIEW pen.w AS SELECT * FROM query('SELECT x FROM twin')",
	                        "CREATE VIEW pen.w AS SELECT * FROM query_table('twin')"}) {
		auto got = run(sql);
		if (!Contains(got, "QoD: a view names the schema of each table it reads") || !Contains(got, "<schema>.twin")) {
			Fail(sql + ": " + got);
		}
	}
	// A query nothing could check, on a table that is not there yet.
	{
		auto got = run("CREATE VIEW pen.w WITH (DEFER_BINDING) AS SELECT * FROM main.later");
		if (!Contains(got, "QoD: the view's query does not bind")) {
			Fail("a deferred view over no table: " + got);
		}
	}
	if (stored("w") != "no row") {
		Fail("a refused view was made: " + stored("w"));
	}

	// ---- a superuser's view is stored as written, and nobody is asked
	duckdb::Connection root(db);
	root.context->registered_state->Insert(qod::kQuackSessionKey, duckdb::make_shared_ptr<FakeQuackSession>());
	qod::RunStrict(root, Handle("u-root", true), "prelude");
	auto asked = decisions;
	auto got = Run(root, "CREATE VIEW pen.r AS SELECT * FROM secret");
	if (got != "ok" || decisions != asked || Contains(stored("r"), "main.")) {
		Fail("a superuser's view: " + got + ", stored as " + stored("r"));
	}
	return failures == 0 ? 0 : 1;
}
