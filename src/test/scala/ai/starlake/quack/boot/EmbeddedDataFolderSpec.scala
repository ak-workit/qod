package ai.starlake.quack.boot

import ai.starlake.quack.boot.EmbeddedDataFolder.State
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.nio.file.{Files, Path}

class EmbeddedDataFolderSpec extends AnyFlatSpec with Matchers:

  /** A root holding `folders`, each with that PG_VERSION, or none. */
  private def folder(folders: (String, Option[String])*): EmbeddedDataFolder =
    val root = Files.createTempDirectory("qod-embedded-folder")
    folders.foreach { (name, version) =>
      val dir = Files.createDirectories(root.resolve(name))
      version.foreach(v => Files.writeString(dir.resolve("PG_VERSION"), s"$v\n"))
    }
    new EmbeddedDataFolder(root, 18)

  private val v14 = Some("14")
  private val v18 = Some("18")

  "state" should "be a first start for an empty root, or one that does not exist" in:
    folder().state shouldBe State.Fresh
    new EmbeddedDataFolder(Path.of("/nowhere/at/all"), 18).state shouldBe State.Fresh

  it should "be usable for the bundled major, whatever lies beside it" in:
    folder("pgdata" -> v18).state shouldBe State.Usable
    folder("pgdata" -> v18, "pgdata-14" -> v14, "pgdata-18.partial" -> v18).state shouldBe
      State.Usable

  it should "leave a pgdata without PG_VERSION to the server, as before" in:
    folder("pgdata" -> None).state shouldBe State.Usable

  it should "name a folder of another major" in:
    folder("pgdata" -> Some("16")).state shouldBe State.Foreign(16)
    folder("pgdata" -> Some("19"), "pgdata-14" -> v14).state shouldBe State.Foreign(19)

  // The three renames that end a move, and what a stop after each leaves.
  it should "do the move again until the old folder has left its place" in:
    folder("pgdata" -> v14, "pgdata-18.partial" -> v18).state shouldBe State.Old
    folder("pgdata" -> v14, "pgdata-18.ready" -> v18).state shouldBe State.Old

  it should "finish the move once it has" in:
    folder("pgdata-14" -> v14, "pgdata-18.ready" -> v18).state shouldBe State.Unfinished

  it should "be done after the last rename" in:
    folder("pgdata" -> v18, "pgdata-14" -> v14).state shouldBe State.Usable

  it should "never read a lone backup as a first start" in:
    val f = folder("pgdata-14" -> v14)
    f.state shouldBe State.OnlyBackup(f.root.resolve("pgdata-14"))

  it should "name the latest of several backups" in:
    val f = folder("pgdata-14" -> v14, "pgdata-14-2" -> v14, "pgdata-14-10" -> v14)
    f.state shouldBe State.OnlyBackup(f.root.resolve("pgdata-14-10"))

  it should "not take a copy being written for a backup" in:
    folder("pgdata-18.partial" -> v18).state shouldBe State.Fresh

  "freeBackup" should "number a name already taken" in:
    folder().freeBackup(14).getFileName.toString shouldBe "pgdata-14"
    folder("pgdata-14" -> v14).freeBackup(14).getFileName.toString shouldBe "pgdata-14-2"
    folder("pgdata-14" -> v14, "pgdata-14-2" -> v14)
      .freeBackup(14)
      .getFileName
      .toString shouldBe "pgdata-14-3"

  "refusal" should "let only a first start and the bundled major through" in:
    EmbeddedDataFolder.refusal(folder()) shouldBe None
    EmbeddedDataFolder.refusal(folder("pgdata" -> v18)) shouldBe None

  it should "say what to do about anything else" in:
    def said(f: EmbeddedDataFolder): String = EmbeddedDataFolder.refusal(f).getOrElse("")
    said(folder("pgdata" -> v14)) should include("run qod serve once on it, which moves it")
    said(folder("pgdata-18.ready" -> v18)) should include("is not finished")
    said(folder("pgdata" -> Some("16"))) should include("made by PostgreSQL 16")
    val lone = folder("pgdata-14" -> v14)
    said(lone) should include(s"rename it to ${lone.pgData}")
    said(lone) should include(s"move it out of ${lone.root}")

  "bundledMajor" should "be the major of the binaries on the classpath" in:
    EmbeddedDataFolder.bundledVersion should fullyMatch regex """\d+\.\d+\.\d+"""
    EmbeddedDataFolder.bundledMajor shouldBe 18
