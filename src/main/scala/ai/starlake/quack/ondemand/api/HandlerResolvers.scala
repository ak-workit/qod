package ai.starlake.quack.ondemand.api

import ai.starlake.quack.model.TenantDb
import ai.starlake.quack.ondemand.PoolSupervisor
import ai.starlake.quack.ondemand.auth.SessionScope
import ai.starlake.quack.ondemand.storage.ManagedBucketMask

/** Small helpers shared verbatim across several `api` handler classes. Kept as free functions
  * (rather than a trait mixed into each handler) so construction stays simple and the call sites
  * stay explicit about which supervisor/map they're resolving against.
  */
object HandlerResolvers:

  /** The stored id of the tenant a request names by its id, in any letter case; None for anything
    * else. A display name never resolves: it is a label, and it can equal another tenant's id.
    */
  def resolveTenantId(sup: PoolSupervisor, raw: String): Option[String] =
    sup.getTenantById(raw).orElse(sup.getTenant(raw)).map(_.id)

  /** Hide secret-like keys ([[TenantDb.isSecretKey]]: pgPassword plus the object-store secret keys)
    * from a metastore/objectStore map before it goes out on the wire.
    */
  def redactPassword(m: Map[String, String]): Map[String, String] =
    m.filterNot { case (k, _) => TenantDb.isSecretKey(k) }

  /** `shown`, a metastore that `stored` resolved to, as `viewer` may read it: no secret for anyone,
    * and for a caller who is not a superuser nothing of QoD's own Postgres server
    * ([[TenantDb.metastoreShownToTenant]]) and nothing of the managed bucket (`mask`).
    */
  def metastoreFor(
      viewer: SessionScope,
      shown: Map[String, String],
      stored: Map[String, String],
      defaults: Map[String, String],
      mask: ManagedBucketMask
  ): Map[String, String] =
    val plain = redactPassword(shown)
    if viewer.superuser then plain
    else TenantDb.metastoreShownToTenant(plain, stored, defaults).map((k, v) => k -> mask.mask(v))
