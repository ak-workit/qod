package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.ondemand.state.OAuthGrantStore

import scala.util.control.NonFatal

/** The credential an export was started with, read again before it publishes ([[ExportRecheck]]).
  */
sealed trait ExportCredential

object ExportCredential:
  /** A management session, by its canonical token (`SessionTokenStore.canonical`): the browser's
    * cookie form ends after its idle time, which an export may outlive. The token is a bearer, so
    * `toString` never shows it, nor does any value that prints this one.
    */
  final case class Session(token: String) extends ExportCredential:
    override def toString: String = "Session(<token>)"

  /** A personal access token, by its id. */
  final case class Pat(id: String) extends ExportCredential

  /** An MCP OAuth access token, by its grant (issue 496), whose id stands where a token id goes. */
  final case class OAuthGrant(id: String) extends ExportCredential

  /** The credential behind a principal's token id: an OAuth grant id
    * ([[OAuthGrantStore.isGrantId]], `oag-<32 hex>`), else a PAT id.
    */
  def ofTokenId(id: String): ExportCredential =
    if OAuthGrantStore.isGrantId(id) then OAuthGrant(id) else Pat(id)

/** Decision 11 and plan decision 7: right before an export's upload completes, the credential it
  * was started with must still be live, its owner's row enabled (and its tenant not disabled, as
  * this replica sees it), the pool still admitting the caller, and the destination unchanged since
  * the export took it. Grants and policies are not read again: they were fixed when the statement
  * started, as for any stream.
  *
  * [[check]] reads in that order (the credential, the owner, the pool, the destination) and stops
  * at the first answer that settles the outcome, so nothing after it is read.
  *
  * Any read that fails fails the export with [[ExportRecheck.Unavailable]] (`check_unavailable`):
  * an export never publishes on a guess. A failed read is told from a "no" by how it ends: every
  * reader throws when it cannot read, except `patLive`, which may also answer None. No reader may
  * answer a "no" (false, `Some(false)`, or None from `destinationNow`) for a read that failed, as
  * that would end the export as though the credential, the account, the pool or the destination had
  * changed. An interrupt or a fatal error propagates out of [[check]], which then answers nothing,
  * so nothing is published either.
  *
  * Every outcome is one of the fixed values of [[ExportRecheck]]: none names a token, a key, a
  * bucket, or what a reader threw.
  *
  * The readers read the control plane, so a caller on a compute thread runs [[check]] in
  * `IO.blocking`.
  */
final class ExportRecheck(
    /** Whether session token `token` (the canonical form) still stands: true only when
      * `CredentialScopes.lookupResult(token)` answers `Ok`. That is the live check, which ends a
      * session with its account (GHSA-4wr4-7rgg-v3fj): a session whose account rows changed answers
      * `Revoked`, which is ended, as are `Expired`, `NoSession` and `Invalid`. Never
      * `SessionTokenStore.get` or `SessionTokenStore.lookupResult`, which know only the signature,
      * the expiry and a logout. A standing that cannot be read throws (`CredentialScopes` does);
      * the reader lets it through and never answers false for it.
      */
    sessionLive: String => Boolean,
    /** Whether personal access token `id` is still live, read through `PatStore.recheck(id)`, whose
      * effective expiry includes the token's maximum lifetime: `Live` is Some(true), `Stopped`
      * (revoked, past that expiry, or gone) Some(false), `Unavailable` None. A read that fails is
      * None or a throw, never Some(false).
      */
    patLive: String => Option[Boolean],
    /** Whether OAuth grant `id` is still live, by the grant store's own rule:
      * `OAuthGrantStore.grant(id).exists(_.live)` (not revoked, its owner enabled and of its
      * tenant, the tenant neither disabled nor opted out of MCP OAuth, used within the idle window,
      * under its cap). A grant gone is false. A read that fails throws, never false.
      */
    grantLive: String => Boolean,
    /** Whether user `userId`'s row still exists and is enabled, as the control plane holds it now,
      * and belongs to a tenant that is not disabled as this replica sees it: its cache learns of a
      * tenant another replica disabled with that change's notification, or at the next refresh. A
      * row gone is false. A read that fails throws, never false.
      */
    ownerEnabled: String => Boolean,
    /** Destination `id` as stored now (`ExportStore.destinationById`), None once it is deleted. A
      * read that fails throws, never None.
      */
    destinationNow: String => Option[ExportDestination]
):
  import ExportRecheck.*

  /** Whether subject `s` may still publish: Right(()) only when every read answered and every
    * answer still holds; else the outcome to record, nothing having been published.
    */
  def check(s: Subject): Either[ExportOutcome, Unit] =
    try
      credentialLive(s.credential) match
        case None        => Left(Unavailable)
        case Some(false) => Left(CredentialEnded)
        case Some(true)  =>
          if !ownerEnabled(s.userId) then Left(AccountDisabled)
          else if !s.poolAdmitted() then Left(PoolAccessLost)
          else if !unchanged(s.destination, destinationNow(s.destination.id)) then
            Left(DestinationChanged)
          else Right(())
    catch case NonFatal(_) => Left(Unavailable)

  /** Some(live), or None when the credential could not be read. */
  private def credentialLive(c: ExportCredential): Option[Boolean] =
    c match
      case ExportCredential.Session(token) => Some(sessionLive(token))
      case ExportCredential.Pat(id)        => patLive(id)
      case ExportCredential.OAuthGrant(id) => Some(grantLive(id))

object ExportRecheck:
  /** What [[ExportRecheck.check]] reads again: the export's `credential`, its owner `userId`, the
    * `destination` as the export took it, and `poolAdmitted`, built by the runner, which alone
    * holds the caller and the pool key.
    *
    * `poolAdmitted` asks the pool's handshake decision (`PoolSupervisor.authorizeHandshakeDetailed`
    * for the caller's request): true when it admits the caller, false when it answers `Denied`. It
    * throws when it answers `Unavailable` (an unreachable OPA, the control plane down) or cannot be
    * asked, and never answers false for that: an `isRight` of the decision would.
    */
  final case class Subject(
      credential: ExportCredential,
      userId: String,
      destination: ExportDestination,
      poolAdmitted: () => Boolean
  )

  /** Whether `now` is the destination `taken`, as the export took it: the same id with the same
    * `updatedAt`. A write that changes a destination (a key rotation included) moves its
    * `updatedAt`, and one deleted then created again under its name has a new id, so either reads
    * as changed. The store takes `updatedAt` from its caller, so every destination write must store
    * one the row did not have (the update handler's `max(now, old + 1)`).
    */
  def unchanged(taken: ExportDestination, now: Option[ExportDestination]): Boolean =
    now.exists(n => n.id == taken.id && n.updatedAt == taken.updatedAt)

  val CredentialEnded: ExportOutcome = ExportOutcome.failed(
    "credential_ended",
    "the session or token that started the export ended before it finished; nothing was published"
  )
  val AccountDisabled: ExportOutcome = ExportOutcome.failed(
    "account_disabled",
    "the account that started the export, or its tenant, is disabled or removed; nothing was " +
      "published"
  )
  val PoolAccessLost: ExportOutcome = ExportOutcome.failed(
    "pool_access_lost",
    "the account that started the export may no longer use its pool; nothing was published"
  )
  val DestinationChanged: ExportOutcome = ExportOutcome.failed(
    "destination_changed",
    "the export's destination was changed or removed while it ran; nothing was published"
  )
  val Unavailable: ExportOutcome = ExportOutcome.failed(
    "check_unavailable",
    "the export's last checks could not be read; nothing was published"
  )
