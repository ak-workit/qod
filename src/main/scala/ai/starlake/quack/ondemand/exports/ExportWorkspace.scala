package ai.starlake.quack.ondemand.exports

import com.typesafe.scalalogging.LazyLogging

import java.io.IOException
import java.nio.channels.{FileChannel, FileLock, OverlappingFileLockException}
import java.nio.file.{Files, NoSuchFileException, Path}
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.StandardOpenOption.{CREATE_NEW, WRITE}
import java.nio.file.attribute.UserPrincipal
import java.util.concurrent.atomic.AtomicBoolean
import scala.jdk.CollectionConverters.*
import scala.util.control.NonFatal

/** The folder one manager's exports put their temporary files in, `<tempDir>/qod-export-<random>/`,
  * its owner's only. It holds a lock file this process keeps locked for as long as it lives, so
  * that another manager under the same `tempDir` can tell a live one's folder from what a dead one
  * left: the operating system drops the lock with the process, however it ended. The JVM drops it
  * too once nothing refers to the lock, so whoever opens a workspace keeps it to the end.
  */
final class ExportWorkspace private (val root: Path, lock: FileLock) extends AutoCloseable:
  private val closed = new AtomicBoolean(false)

  /** Removes the folder and what is in it. The second call does nothing. */
  def close(): Unit =
    if closed.compareAndSet(false, true) then
      try ExportWorkspace.remove(root, lock)
      catch
        case NonFatal(e) =>
          ExportWorkspace.warn(s"cannot remove the export folder $root: ${ExportWorkspace.say(e)}")

object ExportWorkspace extends LazyLogging:
  private val Prefix = "qod-export-"

  /** The lock file of a root, by which the sweep knows one. */
  private[exports] val LockFile = "manager.lock"

  /** A root of its own under `tempDir`, which must exist, once those of dead managers are gone.
    * Throws only when it cannot make its own; a folder it cannot sweep is a warning.
    */
  def open(tempDir: Path): ExportWorkspace =
    val own = Iterator
      .continually(tryOpen(tempDir))
      .take(Attempts)
      .flatten
      .nextOption()
      .getOrElse(throw new IOException(s"cannot lock an export folder under $tempDir"))
    sweep(tempDir, own.root)
    own

  private val Attempts = 5

  /** None when another manager's sweep took the lock between the file's creation and ours, or
    * removed the folder then: a root counts as ours only once we hold a lock on a file still there.
    */
  private def tryOpen(tempDir: Path): Option[ExportWorkspace] =
    // Owner only where the file system has POSIX modes, the JDK's own default for one.
    val root = Files.createTempDirectory(tempDir, Prefix)
    val file = root.resolve(LockFile)
    try
      val channel = FileChannel.open(file, CREATE_NEW, WRITE)
      val held    = lockOf(channel).filter(_ => Files.exists(file, NOFOLLOW_LINKS))
      if held.isEmpty then channel.close()
      held.map(new ExportWorkspace(root, _))
    catch case _: NoSuchFileException => None

  private def lockOf(channel: FileChannel): Option[FileLock] =
    try Option(channel.tryLock())
    catch case _: OverlappingFileLockException => None

  /** Removes the roots under `tempDir` whose manager is gone. */
  private def sweep(tempDir: Path, own: Path): Unit =
    try
      val me       = Files.getOwner(own, NOFOLLOW_LINKS)
      val siblings = Files.newDirectoryStream(tempDir, Prefix + "*")
      try siblings.asScala.filter(_ != own).foreach(sweepOne(_, me))
      finally siblings.close()
    catch
      case NonFatal(e) =>
        warn(s"cannot look for old export folders under $tempDir: ${say(e)}")

  /** Only a real folder of this user's, holding a lock file no living process has locked. A link is
    * never followed, neither the folder nor its lock file; another user's folder, which that user
    * could change while it is being removed, is left alone.
    */
  private def sweepOne(root: Path, me: UserPrincipal): Unit =
    try
      val file = root.resolve(LockFile)
      if Files.isDirectory(root, NOFOLLOW_LINKS) && Files.getOwner(root, NOFOLLOW_LINKS) == me &&
        Files.isRegularFile(file, NOFOLLOW_LINKS)
      then
        val channel = FileChannel.open(file, WRITE, NOFOLLOW_LINKS)
        try lockOf(channel).foreach(remove(root, _))
        finally channel.close()
    catch
      // Another manager's sweep was quicker, or its manager closed it meanwhile.
      case _: NoSuchFileException => ()
      case NonFatal(e)            => warn(s"cannot remove the old export folder $root: ${say(e)}")

  /** Removes `root`, whose lock `lock` is: its lock file after everything else, so that a folder
    * left half removed is found again by the next sweep, and the folder itself once the channel is
    * closed, as Windows keeps the name of an open file until then.
    */
  private def remove(root: Path, lock: FileLock): Unit =
    val file = root.resolve(LockFile)
    try
      val tree = Files.walk(root)
      try
        tree
          .sorted(java.util.Comparator.reverseOrder())
          .filter(p => p != root && p != file)
          .forEach(p => Files.deleteIfExists(p))
      finally tree.close()
      Files.deleteIfExists(file)
    finally lock.acquiredBy().close()
    Files.deleteIfExists(root)

  private def warn(text: String): Unit = logger.warn(text)

  private def say(e: Throwable): String = s"${e.getClass.getSimpleName}: ${e.getMessage}"
