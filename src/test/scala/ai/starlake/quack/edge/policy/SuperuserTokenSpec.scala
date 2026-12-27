package ai.starlake.quack.edge.policy

import ai.starlake.quack.model.PoolKey
import ai.starlake.quack.ondemand.auth.TokenRestriction
import ai.starlake.quack.ondemand.branch.BranchNames
import ai.starlake.quack.ondemand.rbac.{Attenuation, EffectiveSet}
import ai.starlake.quack.ondemand.state.RbacUser
import ai.starlake.quack.route.StatementClassifier
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class SuperuserTokenSpec extends AnyFlatSpec with Matchers:

  private val main   = PoolKey("acme", "acme_sales", "bi")
  private val branch = PoolKey("acme", "acme_sales__br_0a1b2c3d", "__br_0a1b2c3d")
  private val root   = EffectiveSet(RbacUser("u-0", None, "root", "admin"), Nil, Nil, Nil, Nil)
  private val alice  =
    EffectiveSet(RbacUser("u-1", Some("acme"), "alice", "admin"), Nil, Nil, Nil, Nil)

  private def token(verbCeiling: Option[String] = None, branchOnly: Boolean = false) =
    TokenRestriction.Unrestricted.copy(verbCeiling = verbCeiling, branchOnly = branchOnly)

  private def refused(
      of: EffectiveSet,
      r: TokenRestriction,
      pool: PoolKey,
      sql: String
  ): Option[String] =
    SuperuserToken
      .refusal(Attenuation.attenuatedBy(of, r), pool, sql, StatementClassifier.default.classify)
      .map(_.reason)

  private val Reads = List(
    "SELECT * FROM t WHERE id IN (1, 2)",
    "FROM t",
    "WITH a(x) AS (SELECT 1) SELECT count(x) FROM a;",
    "VALUES (1)",
    "SHOW TABLES",
    "DESCRIBE t",
    "SUMMARIZE t",
    "EXPLAIN DELETE FROM t",
    "SELECT * FROM read_parquet('s3://b/x.parquet')"
  )

  private val Writes = List(
    "DELETE FROM t",
    "CREATE TABLE x (i INTEGER)",
    "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
    "EXPLAIN ANALYZE DELETE FROM t",
    "COPY t TO 's3://b/x.csv'",
    "CALL ducklake_expire_snapshots('lake')",
    "SET VARIABLE x = 1",
    "SELECT 1; DELETE FROM t",
    "SELECT 1; SELECT 2",
    ""
  )

  private val Calls = List(
    "SELECT * FROM ducklake_merge_adjacent_files('lake')"      -> "ducklake_merge_adjacent_files",
    "SELECT * FROM \"postgres_execute\" ('pg', 'DELETE ...')"  -> "postgres_execute",
    "SELECT nextval('s')"                                      -> "nextval",
    "SELECT * FROM query('SELECT * FROM post' || 'gres_x(1)')" -> "query",
    "SELECT value FROM duckdb_settings()"                      -> "duckdb_settings"
  )

  "a superuser's token with a ceiling of RO" should "run one read, on any pool" in {
    for pool <- List(main, branch); r <- List(token(Some("RO")), token(Some("ro"), true)) do
      Reads.foreach(sql => withClue(sql)(refused(root, r, pool, sql) shouldBe None))
      Writes.foreach { sql =>
        withClue(sql)(refused(root, r, pool, sql) shouldBe Some("this token may only read"))
      }
      Calls.foreach { (sql, f) =>
        refused(root, r, pool, sql) shouldBe Some(s"this token may only read; it may not call $f")
      }
  }

  "a superuser's branch-only token" should "run one read on a pool that is no branch's" in {
    val r = token(branchOnly = true)
    Reads.foreach(sql => withClue(sql)(refused(root, r, main, sql) shouldBe None))
    (Writes ++ Calls.map(_._1)).foreach { sql =>
      withClue(sql)(refused(root, r, main, sql).getOrElse("") should startWith("write_requires_br"))
      withClue(sql)(refused(root, r, branch, sql) shouldBe None)
    }
  }

  "any other ceiling of a superuser's token" should "refuse the kinds it does not cover" in {
    def over(c: String) = Some(s"this token's verb ceiling ($c) does not allow this statement")
    val rw              = token(Some("RW"))
    refused(root, rw, main, "SELECT 1; DELETE FROM t") shouldBe None
    refused(root, rw, main, "SELECT 1; DROP TABLE t") shouldBe over("RW")
    refused(root, rw, main, "ATTACH 'x' AS y") shouldBe over("RW")
    val ddl = token(Some("DDL"))
    refused(root, ddl, main, "DROP TABLE t") shouldBe None
    refused(root, ddl, main, "SELECT * FROM t") shouldBe over("DDL")
    refused(root, ddl, main, "DROP TABLE t; DELETE FROM u") shouldBe over("DDL")
    Writes.foreach(sql => refused(root, token(Some("ALL")), main, sql) shouldBe None)
    // both restrictions
    refused(root, token(Some("RW"), true), branch, "DROP TABLE t") shouldBe over("RW")
  }

  "any other caller" should "be left to the node" in {
    for sql <- Writes; r <- List(token(Some("RO")), token(branchOnly = true)) do
      withClue(sql) {
        refused(alice, r, main, sql) shouldBe None
        refused(root.copy(system = true), r, main, sql) shouldBe None
        refused(root, TokenRestriction.Unrestricted, main, sql) shouldBe None
      }
  }
