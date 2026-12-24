package ai.starlake.quack.ondemand.api

import ai.starlake.quack.ondemand.auth.SessionScope
import ai.starlake.quack.ondemand.state.OAuthGrantStore
import ai.starlake.quack.ondemand.telemetry.{
  RollupQuery,
  StatementQuery,
  StatementRow,
  TelemetryStore
}
import cats.effect.IO
import com.typesafe.scalalogging.LazyLogging
import sttp.model.StatusCode

/** REST handler for `GET /api/history/trends`, `GET /api/history/statements` and `GET
  * /api/history/statements/{id}/run`.
  *
  * Scoping rules (identical to AuditHandlers):
  *   - Superuser: `tenants` = requested tenant filter (or None).
  *   - Anyone else (a tenant admin, or a caller with no resolvable credential, whose manageable set
  *     is empty): `tenants` pinned to `manageableTenants`; a requested `?tenant=` narrows WITHIN
  *     them only (tenant not in manageable set falls back to the full manageable set, no error, no
  *     existence leak).
  *
  * Rollup rows always carry a tenant value so there is no `includeNullTenant` concern.
  *
  * A statement row's access record is read and answered only with `includeAccessDecision=true`.
  *
  * Pagination for statements: `before` is an opaque cursor string (last row id from a prior
  * response). An invalid cursor is silently ignored. `limit` defaults to 50, clamped to [1, 500].
  *
  * `clientsOf` answers the client host of each OAuth grant of a set that still exists
  * (`OAuthGrantStore.clientHosts` in production), read once per page of statements so that a row an
  * OAuth grant of MCP ran names its chat client (issue #496). Display only: the default answers
  * none, and a failing lookup answers the page without it.
  */
final class HistoryHandlers(
    store: TelemetryStore,
    clientsOf: Set[String] => Map[String, String] = _ => Map.empty
):
  type Out[A] = IO[Either[(StatusCode, ErrorResponse), A]]

  def trends(
      granularity: Option[String],
      from: Option[String],
      to: Option[String],
      tenant: Option[String],
      pool: Option[String],
      apiKey: Option[String]
  )(scopeOf: SessionScope.Resolver): Out[TrendsResponse] = IO.blocking {
    val gran = granularity.getOrElse("")
    if gran != "hour" && gran != "day" then
      Left(
        (
          StatusCode.BadRequest,
          ErrorResponse("invalid_granularity", "granularity must be hour or day")
        )
      )
    else
      val tenants = SessionScope.tenantsFilter(scopeOf(apiKey), tenant)

      for
        f <- QueryParams.instant(from, "from")
        t <- QueryParams.instant(to, "to")
      yield
        val buckets = store.queryRollups(
          RollupQuery(
            granularity = gran,
            tenants = tenants,
            pool = pool,
            from = f,
            to = t
          )
        )
        TrendsResponse(
          buckets = buckets.map(b =>
            TrendBucketEntry(
              bucketStart = b.bucketStart.toString,
              tenant = b.tenant,
              pool = b.pool,
              username = b.username,
              stmtCount = b.stmtCount,
              errorCount = b.errorCount,
              deniedCount = b.deniedCount,
              engineMsSum = b.engineMsSum,
              p50Ms = b.p50Ms,
              p95Ms = b.p95Ms,
              p99Ms = b.p99Ms
            )
          )
        )
  }

  def statements(
      from: Option[String],
      to: Option[String],
      tenant: Option[String],
      pool: Option[String],
      user: Option[String],
      status: Option[String],
      q: Option[String],
      limit: Option[Int],
      before: Option[String],
      apiKey: Option[String],
      after: Option[String] = None,
      includeAccessDecision: Option[Boolean] = None
  )(scopeOf: SessionScope.Resolver): Out[StatementSearchResponse] = IO.blocking {
    val tenants = SessionScope.tenantsFilter(scopeOf(apiKey), tenant)
    val access  = includeAccessDecision.contains(true)

    for
      f       <- QueryParams.instant(from, "from")
      t       <- QueryParams.instant(to, "to")
      afterId <- HistoryCursor.after(before, after)
    yield
      val rows = store.searchStatements(
        StatementQuery(
          tenants = tenants,
          pool = pool,
          user = user,
          status = status,
          q = q,
          from = f,
          to = t,
          limit = limit.getOrElse(50).max(1).min(500),
          beforeId = before.flatMap(_.toLongOption),
          afterId = afterId,
          withAccessDecision = access
        )
      )
      val clients = HistoryHandlers.clientsFor(rows, clientsOf)
      StatementSearchResponse(
        statements = rows.map(HistoryHandlers.rowEntry(_, clients, withAccess = access)),
        nextAfter = afterId.map(a => rows.lastOption.map(_.id).getOrElse(a).toString),
        nextBefore = if afterId.isDefined then None else rows.lastOption.map(_.id.toString)
      )
  }

  /** `GET /api/history/statements/{id}/run`: how one distributed statement ran, for a caller who
    * may read its tenant's history (a superuser any row, a tenant admin their tenants' rows). A
    * missing row, a row of another tenant and a one-node row answer the same 404.
    */
  def statementRun(id: String, apiKey: Option[String])(
      scopeOf: SessionScope.Resolver
  ): Out[StatementRunResponse] = IO.blocking {
    val tenants = SessionScope.tenantsFilter(scopeOf(apiKey), None)
    HistoryHandlers.runOf(
      id.toLongOption.flatMap(store.statementById),
      r => tenants.forall(_.contains(r.event.tenant))
    )
  }

object HistoryHandlers extends LazyLogging:

  /** The client host of each OAuth grant that ran one of `rows`, in one lookup: display only, so a
    * failing lookup answers none and logs one WARN, never failing the history answer.
    */
  def clientsFor(
      rows: List[StatementRow],
      clientsOf: Set[String] => Map[String, String]
  ): Map[String, String] =
    val ids = rows.flatMap(_.event.patId).filter(OAuthGrantStore.isGrantId).toSet
    if ids.isEmpty then Map.empty
    else
      scala.util
        .Try(clientsOf(ids))
        .fold(
          e =>
            logger.warn(
              s"history: reading the clients of ${ids.size} grant(s) failed: ${e.getMessage}"
            )
            Map.empty
          ,
          identity
        )

  /** A history row as the statement lists answer it, `clients` naming the client host of each OAuth
    * grant of the page ([[clientsFor]]): a row a grant ran carries its grant's, while the grant
    * exists. `withAccess` adds the access record, which names roles and policies: the admin list
    * only.
    */
  def rowEntry(
      r: StatementRow,
      clients: Map[String, String] = Map.empty,
      withAccess: Boolean = false
  ): StatementHistoryRowEntry =
    StatementHistoryRowEntry(
      id = r.id.toString,
      ts = r.event.ts.toString,
      username = r.event.username,
      tenant = r.event.tenant,
      pool = r.event.pool,
      nodeId = r.event.nodeId,
      sql = r.event.sql,
      durationMs = r.event.durationMs,
      prepareMs = r.event.prepareMs,
      status = r.event.status,
      error = r.event.error,
      patId = r.event.patId,
      shape = r.event.shape,
      runMode = r.event.runMode,
      fragments = r.event.fragments,
      bytesRead = r.event.bytesRead,
      splitReason = r.event.splitReason,
      tasks = r.event.tasks.map(t => StatementTaskEntry(t.node, t.mode, t.durationMs, t.status)),
      computeMs = r.event.computeMs,
      client = r.event.patId.flatMap(clients.get),
      accessDecision = r.event.accessDecision
        .filter(_ => withAccess)
        .flatMap(io.circe.parser.parse(_).toOption)
    )

  /** The one answer of a statement no caller may see the run of. */
  val NoRun: (StatusCode, ErrorResponse) =
    (StatusCode.NotFound, ErrorResponse("not_found", "no distributed statement with that id"))

  /** How `row` ran, when `allowed` admits it and it ran distributed; else [[NoRun]]. A run's shape
    * was kept when its stage count was (history's `fragments`): never for a principal holding
    * column or row policies, whose row then answers `shapeShown: false` and no profile.
    */
  def runOf(
      row: Option[StatementRow],
      allowed: StatementRow => Boolean
  ): Either[(StatusCode, ErrorResponse), StatementRunResponse] =
    row.filter(r => allowed(r) && r.event.runMode != "one_node") match
      case None    => Left(NoRun)
      case Some(r) =>
        val shown = r.event.fragments.isDefined
        Right(
          StatementRunResponse(
            r.event.runMode,
            shown,
            if shown then r.event.runProfile.flatMap(io.circe.parser.parse(_).toOption) else None
          )
        )
