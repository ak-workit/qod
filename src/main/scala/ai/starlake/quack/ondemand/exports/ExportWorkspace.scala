package ai.starlake.quack.ondemand.exports

import com.typesafe.scalalogging.LazyLogging

import java.io.IOException
import java.nio.channels.{FileChannel, FileLock, OverlappingFileLockException}
import java.nio.file.{Files, NoSuchFileException, Path}
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.StandardOpenOption.{CREATE_NEW, WRITE}
import java.nio.file.attribute.UserPrincipal
import scala.collection.mutable
import scala.jdk.CollectionConverters.*
import scala.util.control.NonFatal

/** Where a manager's exports put their temporary files: a folder each under `tempDir`,
  * `<tempDir>/qod-export-<random>/`, made when the export starts writing and gone when it ends.
  * Nothing here has to outlive an export, so whatever empties `tempDir` between two of them costs
  * nothing.
  *
  * The folder is its owner's only where the file system has POSIX modes; on Windows it has the
  * permissions of its parent, so a `tempDir` there is one other users cannot read.
  *
  * It holds a lock file, locked for as long as the export runs, by which another manager under the
  * same `tempDir` tells a running export's folder from what a dead manager left: the operating
  * system drops the lock with the process, however it ended. So the locks of managers on several
  * hosts that share a volume must work across those hosts.
  */
final class ExportWorkspace private (
    tempDir: Path,
    lockOf: ExportWorkspace.Locking
) extends AutoCloseable:
  import ExportWorkspace.*

  // Also what keeps the locks: the JVM drops one that nothing refers to.
  private val running = mutable.Set.empty[Held]
  private var closed  = false

  /** Runs `write` on an empty folder of its own, removed with whatever is in it when `write` ends,
    * however it does. A folder that cannot be removed is a warning, never `write`'s outcome.
    */
  def withFolder[A](write: Path => A): A =
    val held = take()
    try write(held.files)
    finally
      synchronized(running -= held)
      // Also when `close` was first: what the export wrote since is still there.
      removeQuietly(held)

  /** Removes the folders of the exports still running, which then fail, and lets no other have one.
    * The second call does nothing.
    */
  def close(): Unit =
    val left = synchronized {
      closed = true
      val all = running.toList
      running.clear()
      all
    }
    left.foreach(removeQuietly)

  private def take(): Held =
    if synchronized(closed) then throw new IOException(Closed)
    // Made outside the monitor, so that a disk that hangs holds no other export and no `close`.
    val held = make(tempDir, lockOf)
    val kept = synchronized {
      if !closed then running += held
      !closed
    }
    if !kept then
      removeQuietly(held)
      throw new IOException(Closed)
    held

object ExportWorkspace extends LazyLogging:
  private val Prefix = "qod-export-"

  /** The lock file of an export's folder, by which the sweep knows one. */
  private[exports] val LockFile = "manager.lock"

  /** What the export gets, beside the lock file: [[ParquetExportFile.write]] takes a folder that
    * holds nothing.
    */
  private val FilesFolder = "files"

  private val Setting = "QOD_EXPORT_TEMP_DIR (quack-on-demand.queryExport.tempDir)"

  private val Closed = "the manager is stopping: an export gets no temporary folder"

  /** How a lock is asked for: None when another process or this one has it. */
  private[exports] type Locking = FileChannel => Option[FileLock]

  private val TryLock: Locking = channel => Option(channel.tryLock())

  /** The export folders under `tempDir`, which must exist, once those of dead managers are gone. It
    * makes, locks and removes one first, and throws naming the setting when it cannot; a folder it
    * cannot sweep is a warning. Once per process, before its first export: where locks are POSIX's,
    * looking at the lock file of an export of the same process would drop that export's lock.
    */
  def open(tempDir: Path): ExportWorkspace = open(tempDir, TryLock)

  private[exports] def open(tempDir: Path, lockOf: Locking): ExportWorkspace =
    try
      val probe = make(tempDir, lockOf)
      try sweep(tempDir, probe.root, lockOf)
      finally probe.remove()
      new ExportWorkspace(tempDir, lockOf)
    catch
      case e: LockFailed =>
        throw new IOException(
          s"$Setting: cannot lock a file under '$tempDir': its file system must support file " +
            s"locks (${say(e.getCause)})",
          e.getCause
        )
      case NonFatal(e) =>
        throw new IOException(
          s"$Setting: cannot make and remove an export's folder under '$tempDir' (${say(e)})",
          e
        )

  /** The lock could not even be asked for, which says that the file system has none. */
  private final class LockFailed(cause: IOException) extends IOException(cause)

  /** An export's folder: `root`, held by `lock`, and in it `files`, the export's own. */
  private final class Held(val root: Path, lock: FileLock):
    val files: Path = root.resolve(FilesFolder)

    /** Safe to call twice, by two threads, and once something else removed the folder. */
    def remove(): Unit = synchronized {
      if Files.exists(root, NOFOLLOW_LINKS) then ExportWorkspace.remove(root, lock)
      else lock.acquiredBy().close()
    }

  private val Attempts = 5

  private def make(tempDir: Path, lockOf: Locking): Held =
    Iterator
      .continually(tryMake(tempDir, lockOf))
      .take(Attempts)
      .flatten
      .nextOption()
      .getOrElse(throw new IOException(s"other managers kept taking a new folder in $tempDir"))

  /** None when another manager's sweep took the lock between the file's creation and ours, or
    * removed the folder then: a folder counts as ours only once we hold a lock on a file still
    * there. On any other failure nothing of it is left.
    */
  private def tryMake(tempDir: Path, lockOf: Locking): Option[Held] =
    // Owner only where the file system has POSIX modes, the JDK's own default for one.
    val root = Files.createTempDirectory(tempDir, Prefix)
    val file = root.resolve(LockFile)
    try
      val channel = FileChannel.open(file, CREATE_NEW, WRITE)
      val lock    =
        try locked(channel, lockOf).filter(_ => Files.exists(file, NOFOLLOW_LINKS))
        catch
          case e: IOException =>
            channel.close()
            throw new LockFailed(e)
      lock match
        case None =>
          channel.close()
          None
        case Some(l) =>
          val held = new Held(root, l)
          try Files.createDirectory(held.files)
          catch
            case NonFatal(e) =>
              removeQuietly(held)
              throw e
          Some(held)
    catch
      case _: NoSuchFileException => None
      case NonFatal(e)            =>
        try
          Files.deleteIfExists(file)
          Files.deleteIfExists(root)
        catch case NonFatal(left) => e.addSuppressed(left)
        throw e

  private def locked(channel: FileChannel, lockOf: Locking): Option[FileLock] =
    try lockOf(channel)
    catch case _: OverlappingFileLockException => None

  private def removeQuietly(held: Held): Unit =
    try held.remove()
    catch case NonFatal(e) => warn(s"cannot remove the export folder ${held.root}: ${say(e)}")

  /** Removes the folders under `tempDir` whose manager is gone. */
  private def sweep(tempDir: Path, own: Path, lockOf: Locking): Unit =
    try
      val me       = Files.getOwner(own, NOFOLLOW_LINKS)
      val siblings = Files.newDirectoryStream(tempDir, Prefix + "*")
      try siblings.asScala.filter(_ != own).foreach(sweepOne(_, me, lockOf))
      finally siblings.close()
    catch
      case NonFatal(e) =>
        warn(s"cannot look for old export folders under $tempDir: ${say(e)}")

  /** Only a real folder of this user's, holding a lock file no living process has locked. A link is
    * never followed, neither the folder nor its lock file; another user's folder, which that user
    * could change while it is being removed, is left alone.
    */
  private def sweepOne(root: Path, me: UserPrincipal, lockOf: Locking): Unit =
    try
      val file = root.resolve(LockFile)
      if Files.isDirectory(root, NOFOLLOW_LINKS) && Files.getOwner(root, NOFOLLOW_LINKS) == me &&
        Files.isRegularFile(file, NOFOLLOW_LINKS)
      then
        val channel = FileChannel.open(file, WRITE, NOFOLLOW_LINKS)
        try locked(channel, lockOf).foreach(remove(root, _))
        finally channel.close()
    catch
      // Another manager's sweep was quicker, or its export ended meanwhile.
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
