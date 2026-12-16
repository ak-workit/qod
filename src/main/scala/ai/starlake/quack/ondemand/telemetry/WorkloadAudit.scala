package ai.starlake.quack.ondemand.telemetry

import java.time.Instant

/** Writes `auth.login` (outcome `ok`, `method` `workload`) when a workload identity opens a data
  * plane session: who signed in, as which user, through which issuer, from where. At most one row a
  * minute per front door, tenant, issuer, identity, pool and address, so a workload opening many
  * connections cannot flood the audit. The key reads the cleaned values, so its size is bounded
  * too. A refusal is [[HandshakeAudit]]'s.
  */
final class WorkloadAudit(offer: AuditEvent => Unit, limiter: AuditRateLimiter):
  import AuditRecorder.{clean, MaxDetailChars, MaxNameChars}

  def opened(
      edge: String,
      tenant: String,
      pool: String,
      username: String,
      kind: String,
      issuer: String,
      subject: String,
      caller: String,
      client: Option[String]
  ): Unit =
    val source     = client.map(clean(_, MaxNameChars)).filter(_.nonEmpty).getOrElse("unknown")
    val tenantName = clean(tenant, MaxNameChars)
    val poolName   = clean(pool, MaxNameChars)
    val issuerName = clean(issuer, MaxNameChars)
    val identity   = clean(subject, MaxDetailChars)
    val key = List(edge, tenantName, issuerName, identity, poolName, source).mkString("\u0000")
    if limiter.allow(key) then
      offer(
        AuditEvent(
          Instant.now(),
          "auth",
          clean(username, MaxNameChars),
          "tenant",
          Some(tenantName),
          AuditActions.AuthLogin,
          Some(poolName),
          "ok",
          edge,
          Map(
            "method"  -> "workload",
            "kind"    -> kind,
            "issuer"  -> issuerName,
            "subject" -> identity,
            "caller"  -> clean(caller, MaxDetailChars),
            "source"  -> source
          )
        )
      )

object WorkloadAudit:
  val noop: WorkloadAudit = new WorkloadAudit(_ => (), new AuditRateLimiter())

  /** The journal's queue, as production writes. */
  def toJournal(journal: EventJournal): WorkloadAudit =
    new WorkloadAudit(journal.offer, new AuditRateLimiter())
