package ai.starlake.quack.ondemand.api

import ai.starlake.quack.edge.StatementHistoryStore
import ai.starlake.quack.ondemand.auth.SessionScope
import cats.effect.IO
import sttp.model.StatusCode

/** Reads the router's in-memory ring buffer of recent statement executions. Newest-first, capped at
  * the configured `defaultLimit` when the client doesn't pass one.
  *
  * Tenant scope: each [[ai.starlake.quack.edge.StatementRecord]] carries `PoolKey.tenant`, the
  * tenant's id, matched against the ids in the session's `manageableTenants`. A superuser sees the
  * unfiltered window; a caller with no resolvable credential sees nothing.
  *
  * Caveat: the filter runs AFTER the ring snapshot is taken, so an admin who happens to share the
  * buffer with a noisier tenant may see fewer than `limit` rows. This matches the same trade-off
  * already made for `PoolHandlers.listPools`.
  */
final class StatementHistoryHandlers(
    store: StatementHistoryStore,
    defaultLimit: Int = 50,
    maxLimit: Int = 500
):
  type Out[A] = IO[Either[(StatusCode, ErrorResponse), A]]

  def recent(limit: Option[Int], apiKey: Option[String])(
      scopeOf: SessionScope.Resolver
  ): Out[StatementHistoryResponse] = IO.delay {
    val n      = limit.getOrElse(defaultLimit)
    val capped = math.max(1, math.min(maxLimit, n))
    val snap   = store.snapshot(capped)
    val scope  = scopeOf(apiKey)

    val filtered =
      // Superuser: unrestricted.
      if scope.superuser then snap
      else snap.filter(r => scope.manageableTenants.contains(r.tenant))

    Right(StatementHistoryResponse(filtered.map(StatementHistoryHandlers.toDto)))
  }

object StatementHistoryHandlers:
  /** Ring record -> wire entry. On the companion so the self-scoped [[ProfileHandlers]] renders the
    * same shape from the same ring instead of keeping a second copy in sync.
    */
  def toDto(r: ai.starlake.quack.edge.StatementRecord): StatementHistoryEntry =
    StatementHistoryEntry(
      ts = r.ts.toString,
      user = r.user,
      tenant = r.tenant,
      pool = r.pool,
      nodeId = r.nodeId,
      sql = r.sql,
      durationMs = r.durationMs,
      status = r.status,
      error = r.error,
      prepareDurationMs = r.prepareDurationMs,
      serverName = r.serverName
    )
