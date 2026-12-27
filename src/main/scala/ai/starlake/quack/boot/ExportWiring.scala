package ai.starlake.quack.boot

import ai.starlake.quack.ExportConfig
import ai.starlake.quack.edge.FlightSqlRouter
import ai.starlake.quack.model.{PoolKey, TenantDb}
import ai.starlake.quack.ondemand.PoolSupervisor
import ai.starlake.quack.ondemand.api.{
  CatalogPreviewHandlers,
  ExecCaller,
  PoolPicks,
  SessionTokenStore
}
import ai.starlake.quack.ondemand.auth.PatRecheck
import ai.starlake.quack.ondemand.exports.*
import ai.starlake.quack.ondemand.rbac.{AuthorizedHandshake, AuthzRequest, HandshakeDenial}
import ai.starlake.quack.ondemand.state.OAuthGrantStore
import ai.starlake.quack.ondemand.telemetry.AuditRecorder
import cats.effect.{FiberIO, IO}

import scala.concurrent.duration.*

/** Query exports (issue 495) over the manager's own parts. Built whatever `QOD_EXPORT_ENABLED`
  * says: with it off only new exports are refused, so past jobs are still read and destinations
  * still managed, and there is no `workspace`.
  *
  * A reader here that cannot read throws, never answers "no": [[ExportService]] then answers `503`,
  * and [[ExportRecheck]] ends the export as one whose last checks could not be read.
  */
final class ExportWiring(
    cfg: ExportConfig,
    store: ExportStore,
    workspace: Option[ExportWorkspace],
    sup: PoolSupervisor,
    /** The routed executor MCP's `run_sql` uses, recording what it runs. */
    execute: CatalogPreviewHandlers.PreviewExecutor,
    isLoneRead: String => Boolean,
    /** The manager's own statement limit, as the router holds it. */
    statementTimeout: Option[FiniteDuration],
    /** `CredentialScopes.lookupResult`, which ends a session with its account. */
    session: String => SessionTokenStore.LookupResult,
    pat: String => PatRecheck,
    /** The OAuth grant of that id; None when it is gone. */
    grant: String => Option[OAuthGrantStore.Grant],
    dataFolders: () => Either[String, List[String]],
    limits: ExportDestinationRules.Limits,
    audit: AuditRecorder,
    /** Notes that a pool is in use, for the hibernation sweep (`PoolActivity.touch`). Must keep
      * nothing while that sweep is off, as it alone empties what it keeps.
      */
    touch: PoolKey => Unit
):
  private val exportAudit = ExportAudit.over(audit)

  private val objects: ExportDestination => ExportObjectStore = new S3ExportObjectStore(_)

  /** One decision for a new export and for its last checks. */
  private val poolAdmits: (ExecCaller, PoolKey) => Boolean =
    ExportWiring.poolAdmits(sup.authorizeHandshakeDetailed)

  private val writer: ExportWriter = workspace match
    case Some(w) => new ManagerExportWriter(w)
    case None    => (_, _, _) => throw new IllegalStateException("query exports are off")

  val service: ExportService = new ExportService(
    cfg,
    store,
    new ExportRunner(
      store,
      execute,
      objects,
      writer,
      new ExportRecheck(
        sessionLive = ExportWiring.sessionLive(session),
        patLive = id => ExportWiring.patLive(pat(id)),
        grantLive = id => grant(id).exists(_.live),
        ownerEnabled = id =>
          sup.findUserById(id).exists(u => u.enabled && !u.tenant.exists(sup.tenantDisabled)),
        destinationNow = store.destinationById
      ),
      exportAudit,
      poolAdmits,
      touch,
      TenantDb.textShownToTenant(_, sup.metastoreDefaults)
    ),
    ExportService.Deps(
      isLoneRead = isLoneRead,
      pickPool = ExportWiring.pickPool(sup),
      poolAdmits = poolAdmits,
      // The router's own rule with the router's own values: the limit each try will run under.
      limitFor = (caller, pool) =>
        FlightSqlRouter.statementLimit(
          system = false,
          poolSec = sup.statementTimeoutSec(pool),
          poolSetBySuperuser = sup.statementTimeoutBySuperuser(pool),
          global = statementTimeout,
          caller = caller.statementBound
        ),
      dataFolders = dataFolders,
      objectStore = objects,
      limits = limits,
      audit = exportAudit
    )
  )

  /** The leader's sweep, for as long as the manager serves. It runs while exports are off too, as
    * what an earlier boot left running still has to end.
    */
  def sweepFiber(isLeader: () => Boolean): IO[FiberIO[Nothing]] =
    ExportSweep
      .loop(
        isLeader,
        ExportSweep
          .once(store, objects, ExportDestinationRules.notAllowed(_, limits), exportAudit)
      )
      .start

object ExportWiring:

  /** The longest a shutdown waits for the sweep's cancel. */
  val SweepStop: FiniteDuration = 10.seconds

  /** Cancels the sweep, waiting `within` at most: a pass caught in a call on the control plane ends
    * with that call, which takes up to 45 s when Postgres hangs. What it had begun goes on by
    * itself meanwhile, and what the process ends first, the next leader's sweep does.
    */
  def stopSweep(sweep: FiberIO[Nothing], within: FiniteDuration = SweepStop): IO[Unit] =
    ShutdownCoordinator.atMost(within, "stopping the export sweep")(sweep.cancel)

  /** Whether the pool's handshake decision admits the caller. A decision that is unavailable
    * throws, as one whose control plane reads failed does by itself.
    */
  private[boot] def poolAdmits(
      authorize: AuthzRequest => Either[HandshakeDenial, AuthorizedHandshake]
  )(caller: ExecCaller, pool: PoolKey): Boolean =
    authorize(caller.authzRequest(pool)) match
      case Right(_)                             => true
      case Left(HandshakeDenial.Denied(_))      => false
      case Left(HandshakeDenial.Unavailable(_)) =>
        throw new IllegalStateException("the pool's access decision is unavailable")

  /** Rows that cannot be read throw in `lookup`, so every answer that is not `Ok` is a session that
    * ended.
    */
  private[boot] def sessionLive(lookup: String => SessionTokenStore.LookupResult)(
      token: String
  ): Boolean =
    lookup(token) match
      case SessionTokenStore.LookupResult.Ok(_) => true
      case _                                    => false

  private[boot] def patLive(read: PatRecheck): Option[Boolean] = read match
    case PatRecheck.Live(_)     => Some(true)
    case PatRecheck.Stopped     => Some(false)
    case PatRecheck.Unavailable => None

  /** The pool an export runs on: the database's pool for exports when it has one, whatever pool the
    * caller named ([[ExportService]] refuses the other name once it has judged the caller's
    * access), else as `run_sql` picks one. Every miss reads alike: a pool that serves another
    * database, or a database without a pool, is not told from one that is not there.
    */
  private[boot] def pickPool(sup: PoolSupervisor)(
      tenant: String,
      database: String,
      pool: Option[String]
  ): Either[ExportError, PoolKey] =
    sup.exportsPool(tenant, database) match
      case Some(key) => Right(key)
      case None      =>
        PoolPicks.forDatabase(sup, tenant, database, pool).left.map { _ =>
          val which = pool.fold("no pool")(p => s"no pool '$p'")
          ExportError.notFound("pool_not_found", s"database '$database' has $which")
        }
