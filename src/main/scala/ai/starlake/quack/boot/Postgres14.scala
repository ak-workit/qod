package ai.starlake.quack.boot

import io.zonky.test.db.postgres.util.LinuxUtils

import java.io.InputStream
import java.lang.ProcessBuilder.Redirect
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import java.util.Locale
import java.util.concurrent.CompletableFuture
import scala.jdk.CollectionConverters.*
import scala.util.Try

/** The PostgreSQL 14 programs a migration runs: the server that reads the old folder, and the
  * `pg_dump`, `pg_dumpall` and `psql` that copy out of it. The jar bundles none of them (its
  * packages hold only the server), so `qod serve` hands over a folder that does.
  */
private[boot] final class Postgres14(bin: Path):

  import Postgres14.*

  /** The programs `bin` lacks. */
  def missing: List[String] =
    Programs.filterNot(p => Files.isRegularFile(bin.resolve(exe(p))))

  /** Start the server on `dataFolder` for reading only, on a loopback port of its own and with no
    * Unix socket, so that nothing that knew the old port finds it. A folder left by a crash
    * recovers here, which `StartWaitSec` leaves time for. Statements never reach the log: they can
    * hold secrets.
    */
  def start(dataFolder: Path, port: Int, log: Path): Unit =
    val options = List(
      s"-p $port",
      "-c listen_addresses=127.0.0.1",
      "-c unix_socket_directories=",
      "-c autovacuum=off",
      "-c default_transaction_read_only=on",
      "-c max_locks_per_transaction=1024",
      "-c logging_collector=off",
      "-c log_min_error_statement=panic",
      "-c log_error_verbosity=terse"
    ).mkString(" ")
    val code = pgCtl(
      log,
      "-D",
      dataFolder.toString,
      "-l",
      log.toString,
      "-o",
      options,
      "-w",
      "-t",
      StartWaitSec.toString,
      "start"
    )
    if code != 0 then
      throw new MigrationFailure(
        s"the PostgreSQL 14 server did not start on $dataFolder: ${lastLines(log)}"
      )

  /** Stop the server running on `dataFolder` and wait for it. `mode` is `fast`, a clean stop, or
    * `immediate`, for a folder about to be deleted.
    */
  def stop(dataFolder: Path, mode: String, log: Path): Unit =
    val code =
      pgCtl(log, "-D", dataFolder.toString, "-m", mode, "-w", "-t", StopWaitSec.toString, "stop")
    if code != 0 then
      throw new MigrationFailure(s"the server on $dataFolder did not stop: ${lastLines(log)}")

  /** Copy every role with its attributes, password and memberships. Not stopped by an error, since
    * `postgres` exists on every server and its CREATE ROLE always fails: the caller checks that
    * each role is there.
    */
  def copyRoles(from: Int, to: Int): Unit =
    val dumped = pipe(
      List(program("pg_dumpall"), "--roles-only", "--no-password", "-d", uri(from, "postgres")),
      List(program("psql"), "-X", "-q", "-f", "-", "-d", uri(to, "postgres"))
    )
    if dumped.dumpCode != 0 then
      throw new MigrationFailure(s"the roles could not be read: ${dumped.reason}")

  /** Copy database `name` into the existing, empty one of the same name, in ONE transaction:
    * `DuckLakeCatalogReader.ScheduledSnapshotSql` pairs rows by equal `xmin`, which a transaction
    * per table would tear apart. `terse` keeps row values out of an error.
    */
  def copyDatabase(name: String, from: Int, to: Int): Unit =
    val copied = pipe(
      List(program("pg_dump"), "--no-password", "--no-tablespaces", "-d", uri(from, name)),
      List(
        program("psql"),
        "-X",
        "-q",
        "--single-transaction",
        "-v",
        "ON_ERROR_STOP=1",
        "-v",
        "VERBOSITY=terse",
        "-f",
        "-",
        "-d",
        uri(to, name)
      )
    )
    if copied.dumpCode != 0 || copied.loadCode != 0 then
      throw new MigrationFailure(s"database '$name' could not be copied: ${copied.reason}")

  private def program(name: String): String = bin.resolve(exe(name)).toString

  /** `pg_ctl`'s own output goes to a file, never a pipe: on Windows the server inherits a pipe,
    * which then never ends. The file is not `log`: there the server's `>> log` is opened by `cmd`,
    * which fails while anything else has the file open for writing. As zonky does for its own
    * server, a manager running as root goes through `unshare`, since PostgreSQL refuses to run as
    * root.
    */
  private def pgCtl(log: Path, args: String*): Int =
    val prefix = if LinuxUtils.isUnshareAvailable then List("unshare", "-U") else Nil
    val pb     = builder(prefix ++ (program("pg_ctl") :: args.toList))
    pb.redirectErrorStream(true).redirectOutput(Redirect.appendTo(controlLog(log).toFile))
    val process = pb.start()
    process.getOutputStream.close()
    process.waitFor()

private[boot] object Postgres14:

  val Programs: List[String] = List("postgres", "pg_ctl", "pg_dump", "pg_dumpall", "psql")

  // Crash recovery of a large folder on a slow disk, and the checkpoint of a clean stop.
  private val StartWaitSec = 600
  private val StopWaitSec  = 300

  private val Windows = System.getProperty("os.name").toLowerCase(Locale.ROOT).contains("win")

  private def exe(program: String): String = if Windows then s"$program.exe" else program

  /** A connection string of plain ASCII whatever the database's name: Java encodes an argument in
    * the locale's charset, which under `LANG=C` turns an accent into a question mark.
    */
  private[boot] def uri(port: Int, database: String): String =
    val name = URLEncoder.encode(database, StandardCharsets.UTF_8).replace("+", "%20")
    s"postgresql://postgres@127.0.0.1:$port/$name"

  /** Without the user's own `PG*` variables (PGOPTIONS, PGSSLMODE, PGSERVICE, ...), which libpq
    * reads. The password is the placeholder the manager itself connects with.
    */
  private def builder(command: List[String]): ProcessBuilder =
    val pb = new ProcessBuilder(command.asJava)
    pb.environment().keySet().removeIf(_.toUpperCase(Locale.ROOT).startsWith("PG"))
    pb.environment().put("PGPASSWORD", "postgres")
    pb

  private final case class Piped(dumpCode: Int, loadCode: Int, dumpErr: String, loadErr: String):
    /** A load that fails ends the dump too, with a broken pipe: the load's words come first. */
    def reason: String =
      val told = List(loadErr, dumpErr).map(_.trim).filter(_.nonEmpty)
      told.headOption.fold(s"exit codes $dumpCode and $loadCode")(firstLines)

  /** `dump | load`, the two processes joined by the operating system: nothing goes through this JVM
    * or to disk.
    */
  private def pipe(dump: List[String], load: List[String]): Piped =
    val processes = ProcessBuilder
      .startPipeline(
        List(builder(dump), builder(load).redirectOutput(Redirect.DISCARD)).asJava
      )
      .asScala
      .toList
    processes.head.getOutputStream.close()
    val errors = processes.map(p => CompletableFuture.supplyAsync(() => text(p.getErrorStream)))
    val codes  = processes.map(_.waitFor())
    Piped(codes(0), codes(1), errors(0).join(), errors(1).join())

  private def text(in: InputStream): String =
    try new String(in.readAllBytes(), StandardCharsets.UTF_8)
    finally in.close()

  private def firstLines(s: String): String = s.linesIterator.take(5).mkString(" | ")

  private def controlLog(log: Path): Path = log.resolveSibling(s"${log.getFileName}.ctl")

  /** The files a server started with `log` leaves: what `pg_ctl` said, then what the server said.
    */
  def logs(log: Path): List[Path] = List(controlLog(log), log)

  private def lastLines(log: Path): String =
    val said = logs(log).flatMap(file =>
      Try(new String(Files.readAllBytes(file), StandardCharsets.UTF_8)).toOption.toList
        .flatMap(_.linesIterator.filter(_.trim.nonEmpty))
    )
    if said.isEmpty then "no reason given" else said.takeRight(5).mkString(" | ")

/** A copy that could not be done; the message is for the user. */
private[boot] final class MigrationFailure(message: String) extends RuntimeException(message)
