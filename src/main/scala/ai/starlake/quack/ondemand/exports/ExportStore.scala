package ai.starlake.quack.ondemand.exports

/** The export tables (Liquibase 0074). Every job write but [[insertJob]] applies only to a running
  * job and says whether it did, so a reaped or finished job is never written again. A destination's
  * name is stored lowercase ([[ExportDestination.storedName]]): inserts and lookups by name read it
  * so, whatever case the caller sends.
  */
trait ExportStore:
  /** Insert `d` unless its tenant does not exist, holds a destination of that name or holds
    * [[ExportDestination.MaxPerTenant]] already. A write the store refuses throws
    * [[ExportStore.WriteFailed]], whose message names the failure's class and SQLState only, never
    * the row, which holds the secret.
    */
  def insertDestination(d: ExportDestination): ExportStore.Insert

  /** Replace destination `d.id` of tenant `d.tenantId` while its row still reads the `updatedAt`
    * the change was made from, `readAt`: one that another write moved since is left as it is.
    * `d.updatedAt` must be later than `readAt`, else that other write could not tell. The name, the
    * creation time and the creator stay as stored. A write the store refuses throws
    * [[ExportStore.WriteFailed]], whose message names the failure's class and SQLState only, never
    * the row, which holds the secret.
    */
  def updateDestination(d: ExportDestination, readAt: Long): ExportStore.Update

  /** Delete destination `name` of `tenantId` and return it. Jobs keep their record. */
  def deleteDestination(tenantId: String, name: String): Option[ExportDestination]

  /** `tenantId`'s destinations, by name. */
  def listDestinations(tenantId: String): List[ExportDestination]

  def destination(tenantId: String, name: String): Option[ExportDestination]

  def destinationById(id: String): Option[ExportDestination]

  /** Insert a running job. False, with nothing written, when its user already runs one. */
  def insertJob(j: ExportJob): Boolean

  def job(id: String): Option[ExportJob]

  /** At most `limit` jobs, newest first, of a tenant, a user and the token or grant that made them
    * (None: any), each with only the start of its statement ([[ExportJob.listed]]).
    */
  def listJobs(
      tenantId: Option[String],
      userId: Option[String],
      tokenId: Option[String],
      limit: Int
  ): List[ExportJob]

  /** Record the multipart upload a try started, so the sweep can abort it. */
  def startUpload(id: String, uploadId: String): Boolean

  /** Count one more try and forget the previous try's upload. */
  def nextTry(id: String): Boolean

  def finishJob(id: String, outcome: ExportOutcome): Boolean

  /** Bump the heartbeat of a running job and read its cancel flag. */
  def heartbeat(id: String): ExportStore.Beat

  def requestCancel(id: String): Boolean

  /** Fail every running job silent for more than `silentSec` seconds (`replica_lost`), and answer
    * them as reaped, their upload ids kept, so the sweep can abort those uploads.
    */
  def reapSilent(silentSec: Int): List[ExportJob]

  /** Delete jobs that ended more than `keepDays` days ago; how many. */
  def purgeFinished(keepDays: Int): Int

object ExportStore:
  enum Insert:
    case Inserted, NameTaken, TooMany, NoTenant

  enum Update:
    /** Written: the row as it reads now. */
    case Updated(d: ExportDestination)

    /** The row is there with another `updatedAt` than the one read. */
    case Changed

    /** The tenant has no such destination. */
    case Missing

  enum Beat:
    case Running(cancelRequested: Boolean)

    /** No longer running: ended, reaped or deleted. */
    case Gone

  /** A destination write the database refused. Its message is
    * [[ai.starlake.quack.edge.authz.FailureText.of]] of the failure (the exception's class and its
    * SQLState) and it carries no cause: the database's own message quotes the failing row, the
    * secret included, and a logged cause prints its message.
    */
  final class WriteFailed(message: String) extends RuntimeException(message)

  val ReplicaLost: String = "replica_lost"

  /** Written by the sweep for a replica that may have died after the upload's completion, so it
    * does not say that nothing was published.
    */
  val ReplicaLostText: String =
    "the manager replica running the export stopped answering before it recorded the export's " +
      "end; the file may be at its destination"
