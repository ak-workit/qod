package ai.starlake.quack.ondemand.exports

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.io.{BufferedReader, InputStreamReader}
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.util.concurrent.TimeUnit
import scala.jdk.CollectionConverters.*

/** The other manager of [[ExportWorkspaceSpec]]: opens a workspace under its first argument, prints
  * the root and lives until its input ends or it is killed.
  */
object ExportWorkspaceChild:
  def main(args: Array[String]): Unit =
    val open = ExportWorkspace.open(Path.of(args(0)))
    println(s"root=${open.root}")
    System.in.read()

class ExportWorkspaceSpec extends AnyFlatSpec with Matchers:

  private def inTempDir(f: Path => Unit): Unit =
    val dir = Files.createTempDirectory("export-workspace-spec").toRealPath()
    try f(dir)
    finally ManagerExportWriter.deleteTree(dir)

  private def namesIn(dir: Path): Set[String] =
    val s = Files.list(dir)
    try s.iterator().asScala.map(_.getFileName.toString).toSet
    finally s.close()

  /** What an export leaves behind when its manager dies: its own folder, with a spill in it. */
  private def leftoverIn(root: Path): Unit =
    val spill = Files.createDirectories(root.resolve("qod-export-1").resolve("spill"))
    Files.writeString(spill.resolve("duckdb_temp_storage-0.tmp"), "rows")

  /** Another manager's process with a workspace under `dir`, and its root. */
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
      val out  = new BufferedReader(new InputStreamReader(proc.getInputStream))
      val root = Iterator
        .continually(out.readLine())
        .takeWhile(_ != null)
        .collectFirst { case s"root=$path" => Path.of(path) }
        .getOrElse(fail("the other manager opened no workspace"))
      f(proc, root)
    finally
      proc.destroyForcibly()
      proc.waitFor(30, TimeUnit.SECONDS)

  "open" should "make one root of its own, for its owner only" in inTempDir { dir =>
    val w = ExportWorkspace.open(dir)
    try
      w.root.getParent shouldBe dir
      w.root.getFileName.toString should startWith("qod-export-")
      if Files.getFileStore(w.root).supportsFileAttributeView("posix") then
        Files.getPosixFilePermissions(w.root).asScala.map(_.name).toSet shouldBe
          Set("OWNER_READ", "OWNER_WRITE", "OWNER_EXECUTE")
    finally w.close()
  }

  "close" should "remove the root with whatever is in it, and nothing beside it" in inTempDir {
    dir =>
      Files.writeString(dir.resolve("someone-elses"), "x")
      val w = ExportWorkspace.open(dir)
      leftoverIn(w.root)
      w.close()
      namesIn(dir) shouldBe Set("someone-elses")
      // The shutdown hook and a caller may both close it.
      noException should be thrownBy w.close()
  }

  "The sweep at open" should "leave a live manager's root, and remove it once that one is dead" in
    inTempDir { dir =>
      withOtherManager(dir) { (other, root) =>
        leftoverIn(root)
        val first = ExportWorkspace.open(dir)
        try Files.exists(root.resolve("qod-export-1").resolve("spill")) shouldBe true
        finally first.close()

        other.destroyForcibly()
        other.waitFor(30, TimeUnit.SECONDS) shouldBe true
        Files.exists(root) shouldBe true

        val second = ExportWorkspace.open(dir)
        try namesIn(dir) shouldBe Set(second.root.getFileName.toString)
        finally second.close()
      }
    }

  it should "leave the root of another workspace of its own process" in inTempDir { dir =>
    val one = ExportWorkspace.open(dir)
    try
      val two = ExportWorkspace.open(dir)
      try namesIn(dir) shouldBe Set(one, two).map(_.root.getFileName.toString)
      finally two.close()
    finally one.close()
  }

  it should "never follow a link of that name, nor touch what is not a manager's root" in
    inTempDir { dir =>
      // A folder elsewhere that would be swept if a link to it were followed: a dead root.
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

      ExportWorkspace.open(temp).close()
      Files.isSymbolicLink(link) shouldBe true
      Files.readString(elsewhere.resolve("data"), StandardCharsets.UTF_8) shouldBe "x"
      List(noLock.resolve("data"), linkedLock, file, other).foreach { p =>
        withClue(s"$p: ")(Files.exists(p, NOFOLLOW_LINKS) shouldBe true)
      }
    }

  it should "remove a link inside a dead root without following it" in inTempDir { dir =>
    val kept = Files.createDirectories(dir.resolve("kept"))
    Files.writeString(kept.resolve("data"), "x")
    val temp = Files.createDirectories(dir.resolve("temp"))
    val dead = Files.createDirectories(temp.resolve("qod-export-dead"))
    Files.createFile(dead.resolve(ExportWorkspace.LockFile))
    Files.createSymbolicLink(dead.resolve("link"), kept)

    ExportWorkspace.open(temp).close()
    namesIn(temp) shouldBe Set.empty
    Files.exists(kept.resolve("data")) shouldBe true
  }

  it should "open all the same when a dead root cannot be removed" in inTempDir { dir =>
    assume(Files.getFileStore(dir).supportsFileAttributeView("posix"))
    val dead  = Files.createDirectories(dir.resolve("qod-export-dead"))
    val stuck = Files.createDirectories(dead.resolve("stuck"))
    Files.createFile(dead.resolve(ExportWorkspace.LockFile))
    Files.writeString(stuck.resolve("data"), "x")
    val mode = Files.getPosixFilePermissions(stuck)
    Files.setPosixFilePermissions(stuck, java.util.Set.of())
    try
      val w = ExportWorkspace.open(dir)
      try
        Files.exists(w.root) shouldBe true
        Files.exists(dead.resolve(ExportWorkspace.LockFile)) shouldBe true
      finally w.close()
    finally Files.setPosixFilePermissions(stuck, mode)
    // The next boot finds it again: its lock file goes last.
    ExportWorkspace.open(dir).close()
    namesIn(dir) shouldBe Set.empty
  }
