package ai.starlake.quack.boot

import java.nio.file.{Files, Path}
import scala.jdk.CollectionConverters.*
import scala.util.Try

/** What the embedded control plane's root folder holds, read from its file names and
  * `pgdata/PG_VERSION` alone: no process is started and nothing is written.
  *
  * Next to `pgdata`, the folder in use, a move to another PostgreSQL major leaves
  * `pgdata-<new>.partial` (a copy being written, never trusted), `pgdata-<new>.ready` (a copy
  * finished, checked and cleanly stopped) and `pgdata-<old>` (the backup). [[state]] reads any mix
  * of them, so a move stopped at any point is carried on or done again, never guessed at.
  */
final class EmbeddedDataFolder(val root: Path, val major: Int):

  val pgData: Path  = root.resolve("pgdata")
  val partial: Path = root.resolve(s"pgdata-$major.partial")
  val ready: Path   = root.resolve(s"pgdata-$major.ready")

  def state: EmbeddedDataFolder.State =
    import EmbeddedDataFolder.State
    if Files.isDirectory(pgData) then
      EmbeddedDataFolder.majorOf(pgData) match
        case None | Some(`major`)                     => State.Usable
        case Some(EmbeddedDataFolder.MigratableMajor) => State.Old
        case Some(other)                              => State.Foreign(other)
    else if Files.isDirectory(ready) then State.Unfinished
    else
      backups.lastOption match
        case Some(backup) => State.OnlyBackup(backup)
        case None         => State.Fresh

  /** The backups, oldest first: `pgdata-14`, `pgdata-14-2`, `pgdata-14-3`, ... */
  def backups: List[Path] =
    if !Files.isDirectory(root) then Nil
    else
      val entries = Files.list(root)
      try
        entries
          .iterator()
          .asScala
          .filter(Files.isDirectory(_))
          .flatMap(p =>
            EmbeddedDataFolder.BackupName
              .findFirstMatchIn(p.getFileName.toString)
              .map(m => (m.group(1).toInt, Option(m.group(2)).fold(1)(_.toInt), p))
          )
          .toList
          .sortBy((of, n, _) => (of, n))
          .map(_._3)
      finally entries.close()

  /** The first free backup name for a folder of `oldMajor`. */
  def freeBackup(oldMajor: Int): Path =
    val first = root.resolve(s"pgdata-$oldMajor")
    if !Files.exists(first) then first
    else
      Iterator
        .from(2)
        .map(n => root.resolve(s"pgdata-$oldMajor-$n"))
        .find(!Files.exists(_))
        .get

object EmbeddedDataFolder:

  /** The one major a folder is migrated from, which every release before the move bundled. */
  final val MigratableMajor = 14

  private val BackupName = """^pgdata-(\d+)(?:-(\d+))?$""".r

  enum State:
    /** `pgdata` is of the bundled major, or holds no `PG_VERSION` (an initdb that never ended). */
    case Usable

    /** Nothing here: a first start. */
    case Fresh

    /** `pgdata` is of [[MigratableMajor]]. */
    case Old

    /** The copy is finished and only its last rename is missing. */
    case Unfinished

    /** No `pgdata`, only a backup: an empty start would read as lost data. */
    case OnlyBackup(backup: Path)

    /** `pgdata` is of a major this release neither runs nor migrates. */
    case Foreign(found: Int)

  /** The major PostgreSQL version of a data folder: the first line of its `PG_VERSION`. */
  def majorOf(dataFolder: Path): Option[Int] =
    Try(Files.readString(dataFolder.resolve("PG_VERSION")).linesIterator.next().trim.toInt).toOption

  /** The PostgreSQL version the jar bundles (`Versions.embeddedPostgresBinaries`, stamped by
    * build.sbt).
    */
  lazy val bundledVersion: String =
    val in = getClass.getResourceAsStream("/postgres/VERSION")
    if in == null then sys.error("this build carries no /postgres/VERSION")
    try new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8).trim
    finally in.close()

  def bundledMajor: Int = bundledVersion.takeWhile(_ != '.').toInt

  /** Why a server must not be started on this folder, or None when it may. */
  def refusal(folder: EmbeddedDataFolder): Option[String] =
    folder.state match
      case State.Usable | State.Fresh => None
      case State.Old                  =>
        Some(
          s"${folder.pgData} was made by PostgreSQL $MigratableMajor and this release runs " +
            s"PostgreSQL ${folder.major}: run qod serve once on it, which moves it"
        )
      case State.Unfinished =>
        Some(
          s"the move of ${folder.pgData} to PostgreSQL ${folder.major} is not finished: run qod " +
            "serve once on it, which finishes it"
        )
      case State.OnlyBackup(backup) =>
        Some(
          s"${folder.pgData} is missing, but its backup $backup is there. To use the backup, " +
            s"rename it to ${folder.pgData}. To start empty instead, move it out of ${folder.root}"
        )
      case State.Foreign(found) =>
        Some(
          s"${folder.pgData} was made by PostgreSQL $found and this release runs PostgreSQL " +
            s"${folder.major}: run the QoD release that made it"
        )
