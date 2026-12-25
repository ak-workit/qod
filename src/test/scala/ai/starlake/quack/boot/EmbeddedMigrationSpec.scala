package ai.starlake.quack.boot

import ai.starlake.quack.EmbeddedPostgresConfig
import ai.starlake.quack.boot.EmbeddedDataFolder.State
import ai.starlake.quack.boot.EmbeddedMigration.Outcome
import ai.starlake.quack.ondemand.{PgJdbcUrl, PgTls}
import ai.starlake.quack.ondemand.catalog.DuckLakeCatalogReader
import ai.starlake.quack.ondemand.state.LiquibaseRunner
import io.zonky.test.db.postgres.embedded.EmbeddedPostgres
import org.scalatest.concurrent.Eventually
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import org.scalatest.time.{Millis, Seconds, Span}

import java.io.{ByteArrayOutputStream, File, PrintStream}
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path, StandardOpenOption}
import java.sql.DriverManager
import scala.jdk.CollectionConverters.*
import scala.jdk.OptionConverters.*

/** The move of a real PostgreSQL 14 data folder, made by the spec with the programs `QOD_PG14_BIN`
  * names (a full PostgreSQL 14, `initdb` included; nightly.yml provides one). Cancelled without it.
  */
class EmbeddedMigrationSpec extends AnyFlatSpec with Matchers with Eventually:

  implicit override val patienceConfig: PatienceConfig =
    PatienceConfig(timeout = Span(30, Seconds), interval = Span(200, Millis))

  private val Windows = System.getProperty("os.name").toLowerCase.contains("win")

  private def programs: Path =
    sys.env
      .get("QOD_PG14_BIN")
      .map(_.trim)
      .filter(_.nonEmpty)
      .map(Path.of(_))
      .getOrElse(cancel("QOD_PG14_BIN names no PostgreSQL 14"))

  private def freePort(): Int =
    val s = new java.net.ServerSocket(0)
    try s.getLocalPort
    finally s.close()

  private def shell(root: Path, program: String, args: String*): Unit =
    shellIn(programs, root, program, args*)

  private def shellIn(bin: Path, root: Path, program: String, args: String*): Unit =
    val exe = bin.resolve(if Windows then s"$program.exe" else program).toString
    val pb  = new ProcessBuilder((exe +: args).asJava)
    pb.redirectErrorStream(true).redirectOutput(root.resolve("spec.log").toFile)
    withClue(s"$program ${args.mkString(" ")}: ")(pb.start().waitFor() shouldBe 0)

  private def query(port: Int, db: String, sql: String): List[String] =
    val conn = DriverManager.getConnection(url(port, db), "postgres", "postgres")
    try
      val rs = conn.createStatement().executeQuery(sql)
      Iterator.continually(rs).takeWhile(_.next()).map(_.getString(1)).toList
    finally conn.close()

  private def execute(port: Int, db: String, statements: String*): Unit =
    val conn = DriverManager.getConnection(url(port, db), "postgres", "postgres")
    try statements.foreach(s => conn.createStatement().execute(s))
    finally conn.close()

  private def url(port: Int, db: String): String =
    PgJdbcUrl.build("127.0.0.1", port.toString, db, PgTls.empty)

  /** Run `body` against a 14 server on `folder.pgData`, then stop it: `immediate` is what a crash
    * leaves, a folder to recover.
    */
  private def on14[A](folder: EmbeddedDataFolder, stop: String = "fast")(body: Int => A): A =
    val port = freePort()
    shell(
      folder.root,
      "pg_ctl",
      "-D",
      folder.pgData.toString,
      "-l",
      folder.root.resolve("server.log").toString,
      "-o",
      s"-p $port -c listen_addresses=127.0.0.1 -c unix_socket_directories= " +
        "-c max_locks_per_transaction=1024",
      "-w",
      "start"
    )
    try body(port)
    finally shell(folder.root, "pg_ctl", "-D", folder.pgData.toString, "-m", stop, "-w", "stop")

  private def made14(stop: String = "fast")(fill: Int => Unit): EmbeddedDataFolder =
    programs // cancels before anything is made
    val folder = new EmbeddedDataFolder(Files.createTempDirectory("qod-pg14"), 18)
    shell(
      folder.root,
      "initdb",
      "-A",
      "trust",
      "-U",
      "postgres",
      "-E",
      "UTF-8",
      "-D",
      folder.pgData.toString
    )
    on14(folder, stop)(fill)
    folder

  private def migrate(folder: EmbeddedDataFolder): (Outcome, String) =
    val said    = new ByteArrayOutputStream()
    val outcome =
      EmbeddedMigration.run(folder, Some(programs), new PrintStream(said, true, "UTF-8"))
    (outcome, said.toString(StandardCharsets.UTF_8))

  /** What a manager does: start the bundled server on the folder. */
  private def on18[A](folder: EmbeddedDataFolder)(body: Int => A): A =
    val server = EmbeddedControlPlane.start(
      EmbeddedPostgresConfig(enabled = true, port = freePort(), dataDir = folder.root.toString)
    )
    try body(server.port)
    finally server.stop()

  /** The servers running on a folder of `root`. A stopping one outlives its pid file by a moment.
    */
  private def servers(root: Path): List[String] =
    ProcessHandle
      .allProcesses()
      .iterator()
      .asScala
      .flatMap(p => p.info().commandLine().map[List[String]](List(_)).orElse(Nil))
      .filter(c => c.contains("postgres") && c.contains(root.getFileName.toString))
      .toList

  private def untouched(folder: EmbeddedDataFolder): Unit =
    eventually(servers(folder.root) shouldBe empty)
    folder.state shouldBe State.Old
    Files.exists(folder.partial) shouldBe false
    Files.exists(folder.ready) shouldBe false
    on14(folder)(query(_, "postgres", "SELECT 1") shouldBe List("1"))

  private def failed(outcome: Outcome): String = outcome match
    case Outcome.Failed(reason) => reason
    case other                  => fail(s"expected a failure, got $other")

  "a move" should "carry the control plane, a lake and a name with an accent" in:
    val duckdb = sys.env
      .getOrElse("PATH", "")
      .split(File.pathSeparator)
      .map(d => Path.of(d, if Windows then "duckdb.exe" else "duckdb"))
      .find(Files.isExecutable(_))
      .getOrElse(cancel("no duckdb on PATH"))
    val lakeFiles                                  = Files.createTempDirectory("qod-pg14-lake")
    def lake(port: Int, sql: String): List[String] =
      val catalog = s"host=127.0.0.1 port=$port user=postgres password=postgres dbname=acme_sales"
      val pb      = new ProcessBuilder(duckdb.toString, "-csv", "-noheader")
      pb.environment().put("DUCKDB_AGENT_MODE", "0")
      pb.redirectErrorStream(true)
      val p = pb.start()
      p.getOutputStream.write(
        s"""INSTALL ducklake;
           |LOAD ducklake;
           |INSTALL postgres;
           |LOAD postgres;
           |ATTACH 'ducklake:postgres:$catalog'
           |  AS lake (DATA_PATH '$lakeFiles/', DATA_INLINING_ROW_LIMIT 0);
           |$sql
           |""".stripMargin.getBytes(StandardCharsets.UTF_8)
      )
      p.getOutputStream.close()
      val out = new String(p.getInputStream.readAllBytes(), StandardCharsets.UTF_8)
      withClue(out)(p.waitFor() shouldBe 0)
      out.linesIterator.toList

    val scheduled = s"${DuckLakeCatalogReader.ScheduledSnapshotSql} ORDER BY 1, 2"
    val accent    = "Clés d'été = 1"
    var before    = (List.empty[String], List.empty[String], List.empty[String])
    val folder    = made14() { port =>
      execute(
        port,
        "postgres",
        "CREATE DATABASE qod",
        "CREATE DATABASE acme_sales",
        s"""CREATE DATABASE "$accent""""
      )
      new LiquibaseRunner(url(port, "qod"), "postgres", "postgres").run()
      execute(
        port,
        accent,
        """CREATE TABLE "Été" ("É" text)""",
        """INSERT INTO "Été" VALUES ('é')"""
      )
      lake(
        port,
        """CREATE TABLE lake.t (id INTEGER, v VARCHAR);
          |INSERT INTO lake.t SELECT range, 'a' FROM range(1000);
          |INSERT INTO lake.t SELECT range, 'b' FROM range(1000);
          |INSERT INTO lake.t SELECT range, 'c' FROM range(1000);
          |CALL ducklake_merge_adjacent_files('lake');
          |DELETE FROM lake.t WHERE id < 10;""".stripMargin
      )
      before = (
        query(port, "acme_sales", scheduled),
        query(port, "qod", "SELECT id FROM databasechangelog ORDER BY id"),
        query(port, "qod", "SELECT value FROM qodstate_boot_secret ORDER BY 1")
      )
    }
    before._1 should not be empty

    val (outcome, said) = migrate(folder)
    outcome shouldBe Outcome.Ready
    said should include("copying 3 databases")
    said should include(s"The old folder is kept at ${folder.root.resolve("pgdata-14")}")
    said should not include "not carried over"
    folder.state shouldBe State.Usable
    folder.backups shouldBe List(folder.root.resolve("pgdata-14"))

    on18(folder) { port =>
      query(port, "postgres", "SHOW server_version_num").head should startWith("18")
      new LiquibaseRunner(url(port, "qod"), "postgres", "postgres").run()
      query(port, "qod", "SELECT id FROM databasechangelog ORDER BY id") shouldBe before._2
      query(port, "qod", "SELECT value FROM qodstate_boot_secret ORDER BY 1") shouldBe before._3
      query(port, accent, """SELECT "É" FROM "Été"""") shouldBe List("é")
      query(port, "acme_sales", scheduled) shouldBe before._1
      lake(port, "SELECT count(*) FROM lake.t;").last shouldBe "2970"
      lake(port, "SELECT count(*) FROM lake.t AT (VERSION => 3);").last shouldBe "2000"
      lake(
        port,
        "INSERT INTO lake.t VALUES (1, 'd');\nSELECT count(*) FROM lake.t;"
      ).last shouldBe "2971"
    }
    // The next start has nothing to do and says nothing.
    migrate(folder) shouldBe (Outcome.Ready, "")

  it should "load 5,000 tables of one database in its one transaction" in:
    val folder = made14() { port =>
      execute(port, "postgres", "CREATE DATABASE lake")
      execute(
        port,
        "lake",
        """DO $$ BEGIN FOR i IN 1..5000 LOOP
          |  EXECUTE format('CREATE TABLE t%s (id bigint PRIMARY KEY, v text)', i);
          |END LOOP; END $$""".stripMargin
      )
    }
    migrate(folder)._1 shouldBe Outcome.Ready
    on18(folder)(query(_, "lake", "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'"))
      .shouldBe(List("5000"))

  it should "recover a folder its server did not close" in:
    val folder = made14(stop = "immediate") { port =>
      execute(port, "postgres", "CREATE DATABASE qod")
      execute(port, "qod", "CREATE TABLE t (id int)", "INSERT INTO t SELECT generate_series(1, 9)")
    }
    migrate(folder)._1 shouldBe Outcome.Ready
    on18(folder)(query(_, "qod", "SELECT count(*) FROM t")) shouldBe List("9")

  it should "carry a role and name, without its value, what was set by hand" in:
    val folder = made14() { port =>
      execute(
        port,
        "postgres",
        "CREATE DATABASE qod",
        "CREATE ROLE reporting LOGIN PASSWORD 'pw'",
        "ALTER SYSTEM SET work_mem = '77MB'",
        "ALTER DATABASE qod SET statement_timeout = '88s'"
      )
      execute(port, "qod", "CREATE TABLE t (id int)", "GRANT SELECT ON t TO reporting")
    }
    val (outcome, said) = migrate(folder)
    outcome shouldBe Outcome.Ready
    said should include(
      "server settings work_mem; settings or grants on the database itself of qod"
    )
    said should not include "77MB"
    on18(folder)(
      query(_, "qod", "SELECT has_table_privilege('reporting', 't', 'SELECT')::text")
    ) shouldBe List("true")

  "a failure" should "leave the folder as it was, in the second database too" in:
    // pg_is_in_backup() is gone since PostgreSQL 15.
    val folder = made14() { port =>
      execute(port, "postgres", "CREATE DATABASE a", "CREATE DATABASE b")
      execute(port, "a", "CREATE TABLE t (id int)")
      execute(port, "b", "CREATE VIEW v AS SELECT pg_is_in_backup() AS b")
    }
    failed(migrate(folder)._1) should (include("database 'b'") and include("pg_is_in_backup"))
    untouched(folder)

  it should "include a copy that differs" in:
    // Loading it draws a second value from the sequence.
    val folder = made14() { port =>
      execute(port, "postgres", "CREATE DATABASE a")
      execute(
        port,
        "a",
        "CREATE SEQUENCE s",
        "CREATE MATERIALIZED VIEW m AS SELECT nextval('public.s') AS n"
      )
    }
    failed(migrate(folder)._1) should include("sequence public.s: value 1, copied 2")
    untouched(folder)

  it should "never quote a row" in:
    val folder = made14() { port =>
      execute(port, "postgres", "CREATE DATABASE a")
      execute(
        port,
        "a",
        """CREATE FUNCTION old() RETURNS boolean LANGUAGE sql AS
          |  $$ SELECT current_setting('server_version_num')::int < 150000 $$""".stripMargin,
        "CREATE TABLE t (secret text, CHECK (public.old()))",
        "INSERT INTO t VALUES ('hunter2')"
      )
    }
    val reason = failed(migrate(folder)._1)
    reason should include("violates check constraint")
    reason should not include "hunter2"
    untouched(folder)

  "leftovers" should "be cleared, a server still running on them stopped first" in:
    val folder  = made14()(execute(_, "postgres", "CREATE DATABASE qod"))
    def running =
      EmbeddedControlPlane.livePostmaster(folder.partial).flatMap(p => ProcessHandle.of(p).toScala)
    val made = EmbeddedPostgres
      .builder()
      .setOverrideWorkingDirectory(folder.root.toFile)
      .setDataDirectory(folder.partial.toFile)
      .setCleanDataDirectory(false)
      .start()
    val bin = running.flatMap(_.info().command().toScala).map(Path.of(_).getParent)
    made.close()
    // Started again without zonky, which keeps a lock file open in this JVM: the manager that left
    // a server behind is gone.
    shellIn(
      bin.getOrElse(fail("the server's program is not known")),
      folder.root,
      "pg_ctl",
      "-D",
      folder.partial.toString,
      "-l",
      folder.root.resolve("left.log").toString,
      "-o",
      s"-p ${freePort()} -c listen_addresses=127.0.0.1 -c unix_socket_directories=",
      "-w",
      "start"
    )
    val left = running
    left.map(_.isAlive) shouldBe Some(true)
    Files.createDirectories(folder.ready)
    migrate(folder)._1 shouldBe Outcome.Ready
    // Stopped, not left to notice that its folder is gone.
    left.map(_.isAlive) shouldBe Some(false)

  it should "stay when the pid they name has become another program's" in:
    val folder = made14()(execute(_, "postgres", "CREATE DATABASE qod"))
    Files.createDirectories(folder.partial)
    Files.writeString(
      folder.partial.resolve("postmaster.pid"),
      s"${ProcessHandle.current().pid()}\n"
    )
    migrate(folder)._1 shouldBe Outcome.Ready

  "a refusal" should "leave a folder a server still uses" in:
    val folder = made14()(_ => ())
    on14(folder) { _ =>
      migrate(folder)._1 match
        case Outcome.Refused(reason) => reason should include("still uses")
        case other                   => fail(other.toString)
    }

  it should "leave a folder another move holds" in:
    val folder = made14()(_ => ())
    val held   = FileChannel.open(
      folder.root.resolve("migrate.lock"),
      StandardOpenOption.CREATE,
      StandardOpenOption.WRITE
    )
    try
      held.lock()
      migrate(folder)._1 match
        case Outcome.Refused(reason) => reason should include("already moving")
        case other                   => fail(other.toString)
    finally held.close()

  it should "name the programs it was not given" in:
    val folder = new EmbeddedDataFolder(Files.createTempDirectory("qod-pg14"), 18)
    Files.createDirectories(folder.pgData)
    Files.writeString(folder.pgData.resolve("PG_VERSION"), "14\n")
    val none = Files.createTempDirectory("qod-pg14-none")
    EmbeddedMigration.run(folder, None, System.out) shouldBe a[Outcome.Refused]
    EmbeddedMigration.run(folder, Some(none), System.out) shouldBe
      Outcome.Refused(s"no postgres, pg_ctl, pg_dump, pg_dumpall, psql in $none")

  "an interrupted last rename" should "be finished without the programs" in:
    val folder = new EmbeddedDataFolder(Files.createTempDirectory("qod-pg14"), 18)
    Files.createDirectories(folder.ready)
    Files.writeString(folder.ready.resolve("PG_VERSION"), "18\n")
    Files.createDirectories(folder.root.resolve("pgdata-14"))
    EmbeddedMigration.run(folder, None, System.out) shouldBe Outcome.Ready
    folder.state shouldBe State.Usable
    Files.exists(folder.ready) shouldBe false
