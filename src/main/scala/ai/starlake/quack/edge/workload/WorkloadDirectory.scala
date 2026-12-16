package ai.starlake.quack.edge.workload

import ai.starlake.quack.model.{WorkloadIssuer, WorkloadMapping}
import ai.starlake.quack.ondemand.PoolSupervisor
import ai.starlake.quack.ondemand.state.RbacUser

/** What a workload sign-in reads: issuers from the supervisor's cache, mappings and users from the
  * store, so a deleted mapping or user is seen at once.
  */
trait WorkloadDirectory:
  def tenantId(name: String): Option[String]
  def issuers(tenantId: String): List[WorkloadIssuer]
  def mapping(issuerId: String, subject: String): Option[WorkloadMapping]
  def mappingLive(mappingId: String, userId: String): Boolean
  def user(userId: String): Option[RbacUser]

object WorkloadDirectory:
  def apply(sup: PoolSupervisor): WorkloadDirectory = new WorkloadDirectory:
    def tenantId(name: String): Option[String]          = sup.getTenant(name).map(_.id)
    def issuers(tenantId: String): List[WorkloadIssuer] = sup.workloadIssuers(tenantId)
    def mapping(issuerId: String, subject: String): Option[WorkloadMapping] =
      sup.findWorkloadMapping(issuerId, subject)
    def mappingLive(mappingId: String, userId: String): Boolean =
      sup.workloadMappingLive(mappingId, userId)
    def user(userId: String): Option[RbacUser] = sup.findUserById(userId)
