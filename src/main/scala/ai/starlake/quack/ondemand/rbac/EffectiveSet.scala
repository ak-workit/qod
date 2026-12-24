package ai.starlake.quack.ondemand.rbac

import ai.starlake.quack.ondemand.state._

/** Closure computed for one user at handshake time. Combines the user's direct edges (fetched from
  * Postgres) with the schema-bounded slice cached in [[RbacResolver]]:
  *
  * {{{
  *   effective_roles(U)  = direct_roles(U) ∪ ⋃ roles(g)   for g ∈ groups(U)
  *   effective_pools(U)  = direct_pools(U) ∪ ⋃ pools(g)   for g ∈ groups(U)
  *   effective_perms(U)  = ⋃ permissions(r)               for r ∈ effective_roles(U)
  * }}}
  *
  * One of these is pinned onto each FlightSQL [[ai.starlake.quack.edge.ConnectionContext]] keyed by
  * peerId, and each statement's session handle carries it (the node decider judges with it) without
  * any further joins. The REST surface also exposes it through `/user/{id}/effective` and reuses it
  * inside the role/group/pool columns served by `/user/list`.
  */
final case class EffectiveSet(
    user: RbacUser,
    roles: List[RbacRole],
    groups: List[RbacGroup],
    permissions: List[RolePermission],
    poolPerms: List[PoolPermission],
    columnPolicies: List[RoleColumnPolicy] = Nil,
    rowPolicies: List[RoleRowPolicy] = Nil,
    // Verified token claims of the session that pinned this set; never part of the
    // effective-set cache key (copied in after the cache lookup).
    claims: Map[String, String] = Map.empty,
    // The collapsed verbs a personal access token admits (set by Attenuation from its
    // verbCeiling; None = no ceiling). The QoD arm needs no such field, since attenuation
    // already clipped `permissions`; the OPA arm never reads permissions, so it refuses any
    // access outside this set before asking OPA.
    verbCeiling: Option[Set[ai.starlake.acl.parser.Verb]] = None,
    // RoutedExecutor's system caller (ExecCaller.system): the manager acting for itself, never a
    // user. Set only there; nodes run its statements as NodePrincipal.System.
    system: Boolean = false,
    // The personal access token restriction this set was narrowed by (set by Attenuation, the one
    // place a token narrows a set); None when no token did. The node decision pipeline reads it
    // (branchOnly, and the session context the handle digests). Like `claims`, never part of the
    // effective-set cache key.
    restriction: Option[ai.starlake.quack.ondemand.auth.TokenRestriction] = None,
    // The roles granted to the user itself, as opposed to through a group (`roles` holds both).
    // Shown by the admin UI so its role editor adds and removes only these; no decision reads it.
    directRoles: List[RbacRole] = Nil,
    // The roles each of `groups` carries, by group id. Statement history's access record names the
    // groups a role came through. No decision reads it.
    groupRoles: Map[String, Set[String]] = Map.empty,
    // The groups a sign-in token's claims named and no stored membership does. Also only for the
    // access record.
    claimGroups: Set[String] = Set.empty,
    // The owner's role and group lists, as the set held them before a token narrowed it (set by
    // Attenuation, kept by every later attenuation; None when no token did). Row policy identity
    // tokens (`${roles}`, `${groups}`) are filled from these: a token narrows grants, never the
    // identity a policy sees, or a negative membership predicate would show the token rows its
    // owner is refused.
    policyRoles: Option[List[RbacRole]] = None,
    policyGroups: Option[List[RbacGroup]] = None
):
  /** The roles a row policy's `${roles}` names: the owner's, whatever a token narrowed. */
  def identityRoles: List[RbacRole] = policyRoles.getOrElse(roles)

  /** The groups a row policy's `${groups}` names: the owner's, whatever a token narrowed. */
  def identityGroups: List[RbacGroup] = policyGroups.getOrElse(groups)
