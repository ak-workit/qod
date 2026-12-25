package ai.starlake.quack.cli

import ai.starlake.quack.ManagerConfig
import ai.starlake.quack.Main.given
import ai.starlake.quack.boot.{EmbeddedControlPlane, EmbeddedDataFolder, EmbeddedMigration}
import ai.starlake.quack.boot.EmbeddedMigration.Outcome
import pureconfig.ConfigSource

import java.io.PrintStream
import java.nio.file.{Files, Path, Paths}
import scala.util.control.NonFatal

/** `java -jar qod.jar embedded-postgres migrate [--pg14-bin <folder>]`: makes the embedded control
  * plane's data folder (`QOD_PG_EMBEDDED_DATA_DIR`, else the default one) ready for the PostgreSQL
  * this jar bundles. `qod serve` runs it before the manager, and only when the folder is of another
  * major or a move was not finished.
  *
  * Exit 0 the folder can be started, 1 refused with nothing tried (usage included), 2 the copy was
  * tried and undone.
  */
object EmbeddedMigrateCli:

  private val Usage = "usage: embedded-postgres migrate [--pg14-bin <folder>]"

  def run(args: List[String], out: PrintStream, err: PrintStream): Int =
    runWith(args, err, loadConfig, EmbeddedMigration.run(_, _, out))

  private def loadConfig(): ManagerConfig =
    ConfigSource.default.at("quack-on-demand").loadOrThrow[ManagerConfig]

  private[cli] def runWith(
      args: List[String],
      err: PrintStream,
      loadCfg: () => ManagerConfig,
      migrate: (EmbeddedDataFolder, Option[Path]) => Outcome
  ): Int =
    val programs = args match
      case "migrate" :: Nil                      => Some(None)
      case "migrate" :: "--pg14-bin" :: b :: Nil => Some(Some(Paths.get(b)))
      case _                                     => None
    programs match
      case None =>
        err.println(Usage)
        1
      case Some(pg14Bin) =>
        try
          val root   = EmbeddedControlPlane.resolveDataDir(loadCfg().embeddedPostgres.dataDir)
          val folder = new EmbeddedDataFolder(root, EmbeddedDataFolder.bundledMajor)
          migrate(folder, pg14Bin) match
            case Outcome.Ready           => 0
            case Outcome.Refused(reason) =>
              err.println(s"error: $reason")
              1
            case Outcome.Failed(reason) =>
              err.println(
                s"error: ${folder.pgData} could not be moved to PostgreSQL ${folder.major}: $reason"
              )
              err.println(
                if Files.isDirectory(folder.pgData) then
                  "It is as it was: the previous QoD release still runs on it."
                else "The copy is complete: run the same command again to finish."
              )
              2
        catch
          case NonFatal(e) =>
            err.println(s"error: ${Option(e.getMessage).getOrElse(e.toString)}")
            1
