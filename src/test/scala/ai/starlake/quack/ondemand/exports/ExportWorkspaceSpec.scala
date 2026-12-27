package ai.starlake.quack.ondemand.exports

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.io.{BufferedReader, IOException, InputStreamReader}
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.util.concurrent.TimeUnit
import scala.jdk.CollectionConverters.*
import scala.util.Using

/** The other manager of [[ExportWorkspaceSpec]]: runs an export under its first argument, prints
  * the folder it got and holds it until its input ends or it is killed.
  */
object ExportWorkspaceChild:
  def main(args: Array[String]): Unit =
    ExportWorkspace.open(Path.of(args(0))).withFolder { folder =>
      println(s"folder=$folder")
      System.in.read()
    }

class ExportWorkspaceSpec extends AnyFlatSpec with Matchers:

  private def inTempDir(f: Path => Unit): Unit =
    val dir = Files.createTempDirectory("export-workspace-spec").toRealPath()
    try f(dir)
    finally removeAll(dir)

  private def removeAll(dir: Path): Unit =
    Using.resource(Files.walk(dir))(
      _.sorted(java.util.Comparator.reverseOrder[Path]()).forEach(p => Files.deleteIfExists(p))
    )

  private def namesIn(dir: Path): Set[String] =
    Using.resource(Files.list(dir))(_.iterator().asScala.map(_.getFileName.toString).toSet)

  /** What an export has in its folder while it writes. */
  private def writeIn(folder: Path): Unit =
    val spill = Files.createDirectories(folder.resolve("spill"))
    Files.writeString(spill.resolve("duckdb_temp_storage-0.tmp"), "rows")

  private def posix(dir: Path): Boolean =
    Files.getFileStore(dir).supportsFileAttributeView("posix")

  /** A folder whose content the owner cannot remove, as `f` runs. */
  private def stuck(folder: Path)(f: => Unit): Unit =
    val inner = Files.createDirectories(folder.resolve("stuck"))
    Files.writeString(inner.resolve("data"), "x")
    val mode = Files.getPosixFilePermissions(inner)
    Files.setPosixFilePermissions(inner, java.util.Set.of())
    try f
    finally Files.setPosixFilePermissions(inner, mode)

  /** Another manager's process with an export running under `dir`, and that export's folder. */
  private def withOtherManager(dir: Path)(f: (Process, Path) => Unit): Unit =
    val java = Path.of(System.getProperty("java.home"), "bin", "java").toString
    val proc = new ProcessBuilder(
      java,
      "-cp",
      System.getProperty("java.class.path"),
      ExportWorkspaceChild.getClass.getName.stripSuffix("$"),
      dir.toString
    ).redirectError(ProcessBuilder.Redirect.DISCARD).start()
    try
      val out    = new BufferedReader(new InputStreamReader(proc.getInputStream))
      val folder = Iterator
        .continually(out.readLine())
        .takeWhile(_ != null)
        .collectFirst { case s"folder=$path" => Path.of(path) }
        .getOrElse(fail("the other manager's export got no folder"))
      f(proc, folder)
    finally
      proc.destroyForcibly()
      proc.waitFor(30, TimeUnit.SECONDS)

  "withFolder" should "give each export an empty folder of its own, and remove it after" in
    inTempDir { dir =>
      Files.writeString(dir.resolve("someone-elses"), "x")
      val w = ExportWorkspace.open(dir)
      // What proved that it can has left nothing.
      namesIn(dir) shouldBe Set("someone-elses")
      val answer = w.withFolder { one =>
        namesIn(one) shouldBe Set.empty
        writeIn(one)
        val root = one.getParent
        root.getParent shouldBe dir
        root.getFileName.toString should startWith("qod-export-")
        if posix(root) then
          Files.getPosixFilePermissions(root).asScala.map(_.name).toSet shouldBe
            Set("OWNER_READ", "OWNER_WRITE", "OWNER_EXECUTE")
        w.withFolder { two =>
          namesIn(two) shouldBe Set.empty
          two should not be one
        }
        Files.exists(one.resolve("spill")) shouldBe true
        7
      }
      answer shouldBe 7
      namesIn(dir) shouldBe Set("someone-elses")
    }

  it should "remove the folder of an export that fails, and answer its failure" in inTempDir {
    dir =>
      val lost = new RuntimeException("the node went away")
      val w    = ExportWorkspace.open(dir)
      intercept[RuntimeException](w.withFolder { folder =>
        writeIn(folder)
        throw lost
      }) shouldBe theSameInstanceAs(lost)
      namesIn(dir) shouldBe Set.empty
  }

  it should "answer the export's own outcome when its folder cannot be removed" in inTempDir {
    dir =>
      assume(posix(dir))
      val w = ExportWorkspace.open(dir)
      // Held past the export's end, which is when the removal is tried.
      var folder = Option.empty[Path]
      val inner  = w.withFolder { f =>
        folder = Some(f)
        val locked = Files.createDirectories(f.resolve("stuck"))
        Files.writeString(locked.resolve("data"), "x")
        Files.setPosixFilePermissions(locked, java.util.Set.of())
        7
      }
      inner shouldBe 7
      folder.map(_.resolve("stuck")).filter(Files.exists(_)).foreach { locked =>
        Files.setPosixFilePermissions(
          locked,
          java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")
        )
      }
      // Its lock went with the export, so the next boot takes it away.
      ExportWorkspace.open(dir)
      namesIn(dir) shouldBe Set.empty
  }

  "close" should "remove the folders of running exports, and let no other have one" in inTempDir {
    dir =>
      Files.writeString(dir.resolve("someone-elses"), "x")
      val w = ExportWorkspace.open(dir)
      w.withFolder { folder =>
        writeIn(folder)
        w.close()
        namesIn(dir) shouldBe Set("someone-elses")
        intercept[IOException](w.withFolder(_ => ())).getMessage should include("stopping")
        // What the export still writes goes with it.
        writeIn(folder)
      }
      namesIn(dir) shouldBe Set("someone-elses")
      noException should be thrownBy w.close()
  }

  "The sweep at open" should "leave a running export's folder, and remove it once its manager " +
    "is dead" in inTempDir { dir =>
      withOtherManager(dir) { (other, folder) =>
        writeIn(folder)
        ExportWorkspace.open(dir)
        Files.exists(folder.resolve("spill")) shouldBe true

        other.destroyForcibly()
        other.waitFor(30, TimeUnit.SECONDS) shouldBe true
        Files.exists(folder) shouldBe true

        ExportWorkspace.open(dir)
        namesIn(dir) shouldBe Set.empty
      }
    }

  it should "leave the folder of an export of its own process" in inTempDir { dir =>
    ExportWorkspace.open(dir).withFolder { folder =>
      ExportWorkspace.open(dir)
      Files.exists(folder) shouldBe true
    }
  }

  it should "never follow a link of that name, nor touch what is not an export's folder" in
    inTempDir { dir =>
      // A folder elsewhere that would be swept if a link to it were followed: a dead export's.
      val elsewhere = Files.createDirectories(dir.resolve("elsewhere"))
      Files.createFile(elsewhere.resolve(ExportWorkspace.LockFile))
      Files.writeString(elsewhere.resolve("data"), "x")
      val temp   = Files.createDirectories(dir.resolve("temp"))
      val link   = Files.createSymbolicLink(temp.resolve("qod-export-link"), elsewhere)
      val noLock = Files.createDirectories(temp.resolve("qod-export-no-lock-file"))
      Files.writeString(noLock.resolve("data"), "x")
      val linkedLock = Files.createDirectories(temp.resolve("qod-export-linked-lock"))
      Files.createSymbolicLink(
        linkedLock.resolve(ExportWorkspace.LockFile),
        elsewhere.resolve(ExportWorkspace.LockFile)
      )
      val file  = Files.writeString(temp.resolve("qod-export-file"), "x")
      val other = Files.createDirectories(temp.resolve("other"))
      Files.createFile(other.resolve(ExportWorkspace.LockFile))

      ExportWorkspace.open(temp)
      Files.isSymbolicLink(link) shouldBe true
      Files.readString(elsewhere.resolve("data"), StandardCharsets.UTF_8) shouldBe "x"
      List(noLock.resolve("data"), linkedLock, file, other).foreach { p =>
        withClue(s"$p: ")(Files.exists(p, NOFOLLOW_LINKS) shouldBe true)
      }
    }

  it should "remove a link inside a dead export's folder without following it" in inTempDir { dir =>
    val kept = Files.createDirectories(dir.resolve("kept"))
    Files.writeString(kept.resolve("data"), "x")
    val temp = Files.createDirectories(dir.resolve("temp"))
    val dead = Files.createDirectories(temp.resolve("qod-export-dead"))
    Files.createFile(dead.resolve(ExportWorkspace.LockFile))
    Files.createSymbolicLink(dead.resolve("link"), kept)

    ExportWorkspace.open(temp)
    namesIn(temp) shouldBe Set.empty
    Files.exists(kept.resolve("data")) shouldBe true
  }

  it should "open all the same when a dead export's folder cannot be removed" in inTempDir { dir =>
    assume(posix(dir))
    val dead = Files.createDirectories(dir.resolve("qod-export-dead"))
    Files.createFile(dead.resolve(ExportWorkspace.LockFile))
    stuck(dead) {
      ExportWorkspace.open(dir).withFolder(folder => Files.exists(folder) shouldBe true)
      Files.exists(dead.resolve(ExportWorkspace.LockFile)) shouldBe true
    }
    // The next boot finds it again: its lock file goes last.
    ExportWorkspace.open(dir)
    namesIn(dir) shouldBe Set.empty
  }

  "open" should "say that the file system must support locks when none can be taken" in
    inTempDir { dir =>
      var asked = Option.empty[FileChannel]
      val e     = intercept[IOException](
        ExportWorkspace.open(
          dir,
          channel =>
            asked = Some(channel)
            throw new IOException("Operation not supported")
        )
      )
      List("QOD_EXPORT_TEMP_DIR", dir.toString, "must support file locks", "not supported")
        .foreach(e.getMessage should include(_))
      asked.map(_.isOpen) shouldBe Some(false)
      namesIn(dir) shouldBe Set.empty
    }

  it should "name the setting and the path when it cannot make a folder there" in inTempDir { dir =>
    val missing = dir.resolve("missing")
    val e       = intercept[IOException](ExportWorkspace.open(missing))
    List("QOD_EXPORT_TEMP_DIR", s"'$missing'").foreach(e.getMessage should include(_))
    e.getMessage should not include "locks"
  }
