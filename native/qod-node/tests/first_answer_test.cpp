// Engine test for the size of the first answer to a statement (RegisterFirstAnswerPolicy), over real
// quack requests: one database serves on a loopback port and reads back from itself, and DuckDB's own
// HTTP log says how large each answer was. Exits 77 (CTest's skip) when quack cannot be installed on
// this host.

#include "duckdb.hpp"
#include "node_config.hpp"
#include "sql_script.hpp"

#include <iostream>
#include <string>

namespace {

int failures = 0;

void Expect(bool ok, const std::string &what) {
	if (!ok) {
		std::cerr << "FAIL: " << what << std::endl;
		failures++;
	}
}

//! The first cell of `sql`'s answer as text, or its error.
std::string Cell(duckdb::Connection &con, const std::string &sql) {
	auto result = con.Query(sql);
	if (result->HasError()) {
		return "error: " + result->GetError();
	}
	auto chunk = result->FetchRaw();
	return chunk && chunk->size() > 0 ? chunk->GetValue(0, 0).ToString() : "no row";
}

} // namespace

int main() {
	const std::string setting = "SELECT current_setting('quack_prepare_inline_rows')::VARCHAR";
	duckdb::DBConfig config;
	qod::RegisterFirstAnswerPolicy(config);
	duckdb::DuckDB db(nullptr, &config);
	duckdb::Connection con(db);
	if (con.Query("INSTALL quack")->HasError() || con.Query("LOAD quack")->HasError()) {
		std::cout << "SKIP: quack cannot be installed on this host" << std::endl;
		return 77;
	}
	Expect(Cell(con, setting) == "2048", "quack_prepare_inline_rows once quack loaded: " + Cell(con, setting));

	auto url = Cell(con, qod::ServeStatement("127.0.0.1", 0, "first-answer-token"));
	auto port = url.substr(url.rfind(':') + 1);
	Expect(!con.Query("CALL enable_logging('HTTP')")->HasError(), "the HTTP log");
	// 30,000 rows of 10 KB, every value its own: 300 MB in all.
	auto read = con.Query("CREATE TABLE got AS SELECT i, v, row_number() OVER () - 1 AS n FROM quack_query("
	                      "'quack:127.0.0.1:" + port + "', "
	                      "'SELECT i, repeat(''x'', 10000) || i AS v FROM range(30000) r(i)', "
	                      "token := 'first-answer-token', disable_ssl := true)");
	Expect(!read->HasError(), "reading the rows back from " + url + ": " + (read->HasError() ? read->GetError() : ""));
	Expect(Cell(con, "SELECT count(*) FROM got") == "30000", "every row comes: " + Cell(con, "SELECT count(*) FROM got"));
	Expect(Cell(con, "SELECT count(*) FROM got WHERE i <> n OR v <> repeat('x', 10000) || i") == "0",
	       "the rows come in order, each whole");

	// quack closes a part once it holds quack_target_batch_bytes (32 MiB), so one is at most that and the
	// 2,048 rows (20 MB here) that took it there.
	const std::string sizes = "(SELECT response.headers['Content-Length']::BIGINT AS bytes FROM "
	                          "duckdb_logs_parsed('HTTP') WHERE request.type = 'POST')";
	auto largest = Cell(con, "SELECT coalesce(max(bytes), 0) FROM " + sizes);
	Expect(Cell(con, "SELECT sum(bytes) > 300000000 FROM " + sizes) == "true", "the log holds every answer");
	Expect(Cell(con, "SELECT max(bytes) <= 64 * 1024 * 1024 FROM " + sizes) == "true",
	       "the largest answer is " + largest + " bytes");

	// What a trusted init statement sets once quack is loaded stays.
	Expect(!con.Query("SET GLOBAL quack_prepare_inline_rows = 500")->HasError(), "SET quack_prepare_inline_rows");
	Expect(Cell(con, setting) == "500", "a value set after quack loaded: " + Cell(con, setting));

	if (failures == 0) {
		std::cout << "first_answer_test: all passed" << std::endl;
	}
	return failures == 0 ? 0 : 1;
}
