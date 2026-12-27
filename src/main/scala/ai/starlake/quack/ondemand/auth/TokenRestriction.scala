package ai.starlake.quack.ondemand.auth

import java.util.Locale
import java.time.Instant

/** The scope carried by one personal access token, always relative to its owner's grants.
  *
  * `None` on a set axis means "unrestricted on this axis"; `Some(Set.empty)` means "nothing on this
  * axis". The two are deliberately different and every read path must keep them apart.
  */
final case class TokenRestriction(
    roles: Option[Set[String]],
    databases: Option[Set[String]],
    pools: Option[Set[String]],
    tools: Option[Set[String]],
    verbCeiling: Option[String],
    dropAdmin: Boolean,
    stmtTimeoutMs: Option[Int],
    maxRows: Option[Int],
    expiresAt: Option[Instant],
    /** Epic 1: WRITE/DDL statements are admitted only on a branch (never on a live tenant-db);
      * reads stay as granted. A parent's `true` cannot be lowered by a child. Enforced by the
      * node's decide step for a tenant user's token, and by the router for a superuser's
      * ([[ai.starlake.quack.edge.policy.SuperuserToken]]).
      */
    branchOnly: Boolean = false
):
  def allowsDatabase(db: String): Boolean = databases.forall(_.contains(db))

  /** A ceiling of `RO`: the token reads and never writes, in SQL, on REST and on MCP alike. In SQL
    * the node's decide step holds a tenant user's token to it, and the router a superuser's
    * ([[ai.starlake.quack.edge.policy.SuperuserToken]]).
    */
  def readOnly: Boolean = verbCeiling.exists(v => TokenRestriction.covers(v) == Set("Read"))

  /** Plain axis membership. A branch pool (`__br_<id8>`) is never named on the axis; the routed
    * executor resolves it to "any pool of the parent tenant-db" before consulting this.
    */
  def allowsPool(pool: String): Boolean = pools.forall(_.contains(pool))
  def allowsTool(tool: String): Boolean = tools.forall(_.contains(tool))

  /** Whether this token holds none of its owner's admin or platform standing, on any surface
    * (GHSA-vg6c-5r7v-wqr8). No admin route and no admin MCP tool holds a token to its `roles`,
    * `databases`, `pools`, `branchOnly` or a verb ceiling of `RW` or `DDL`: creating a user,
    * deleting a database or granting a role is no statement, so with its owner's admin standing
    * such a token would reach every database, pool and role that owner administers, and do what its
    * ceiling forbids. So the standing is kept only by the restrictions the admin API honours or
    * that bound statements alone: the expiry, `maxRows`, `stmtTimeoutMs`, a ceiling of
    * [[TokenRestriction.KeepsAdminCeilings]] (`RO`, as `ReadOnlyCeilingRoutes` holds every route to
    * reads, or `ALL`, no ceiling), and `tools`, which MCP checks per call ([[dropsAdminOnApi]]
    * judges it on `/api`). Written as what keeps the standing, so an axis added later drops it
    * until it is listed there.
    */
  def dropsAdmin: Boolean =
    copy(
      tools = None,
      verbCeiling = verbCeiling.filterNot(v =>
        TokenRestriction.KeepsAdminCeilings.contains(v.toUpperCase(Locale.ROOT))
      ),
      stmtTimeoutMs = None,
      maxRows = None,
      expiresAt = None
    ) != TokenRestriction.Unrestricted

  /** [[dropsAdmin]] on the management API (`/api`), where a `tools` restriction drops the standing
    * too: the axis lists MCP tools and [[TokenRestriction.RestTool]], and no route of `/api` is
    * either. MCP checks the axis on every call, so there a token restricted on it keeps its owner's
    * admin tools that it lists.
    */
  def dropsAdminOnApi: Boolean = dropsAdmin || tools.isDefined

  /** Why the FlightSQL wire cannot honour this token, if it cannot: the axes only the routed
    * executor (MCP, REST) enforces. `databases` and `pools` are checked at the handshake; `roles`,
    * `verbCeiling` and `branchOnly` reach the node through the handshake's
    * `AuthzRequest.restriction`. `dropAdmin` is not enforced by the node (its decide step only
    * forwards it to OPA): it matters for the SQL admin dialect, which a FlightSQL session opened
    * with a token never uses, as on REST and MCP.
    */
  def flightSqlRefusal: Option[String] =
    val unsupported = List(
      Option.when(tools.isDefined)("tools"),
      Option.when(maxRows.isDefined)("maxRows"),
      Option.when(stmtTimeoutMs.isDefined)("stmtTimeoutMs")
    ).flatten
    Option.when(unsupported.nonEmpty)(
      s"this token restricts ${unsupported.mkString(", ")}, which FlightSQL cannot enforce: " +
        "create a token without them for SQL tools"
    )

object TokenRestriction:

  /** The REST data edge's entry on the `tools` axis: a PAT whose `tools` list omits it cannot read
    * through `/data/v1`, and a PAT with no `tools` restriction is admitted. It is not an MCP tool,
    * so the MCP registry must never register a tool of that name, or one allowlist entry would
    * admit two surfaces.
    */
  val RestTool: String = "rest"

  /** Names on the `tools` axis that belong to a surface other than MCP; `McpRoutes` refuses to
    * register an MCP tool under any of them.
    */
  val ReservedToolNames: Set[String] = Set(RestTool)

  val Unrestricted: TokenRestriction =
    TokenRestriction(None, None, None, None, None, dropAdmin = false, None, None, None)

  /** The verb ceilings under which a token keeps its owner's admin standing ([[dropsAdmin]]): `RO`,
    * which every route honours, and `ALL`, which restricts nothing.
    */
  val KeepsAdminCeilings: Set[String] = Set("RO", "ALL")

  /** Collapsed verbs a canonical grant verb covers, mirroring `GrantMatch.verbCovers`. This is a
    * lattice ordered by subset, NOT a chain: `DDL` does not cover `Read`, so there is no valid
    * `DDL > RW > RO` ranking and none must be introduced.
    */
  def covers(verb: String): Set[String] = verb.toUpperCase(Locale.ROOT) match
    case "RO"  => Set("Read")
    case "RW"  => Set("Read", "Write")
    case "DDL" => Set("Ddl")
    case "ALL" => Set("Read", "Write", "Ddl")
    case _     => Set.empty

  /** The canonical verb whose coverage is exactly `s`, if any. The four coverage sets are closed
    * under intersection, so a clip always lands on one of them or on the empty set.
    */
  def verbOf(s: Set[String]): Option[String] =
    List("RO", "RW", "DDL", "ALL").find(v => covers(v) == s)

  /** The only constructor used at mint time. Returns the effective restriction for the child, or
    * `Left(axis)` naming the first axis on which the child tried to widen.
    */
  def narrow(
      parent: TokenRestriction,
      child: TokenRestriction
  ): Either[String, TokenRestriction] =

    def set(
        axis: String,
        p: Option[Set[String]],
        c: Option[Set[String]]
    ): Either[String, Option[Set[String]]] = (p, c) match
      case (_, None)            => Right(p)
      case (None, Some(cs))     => Right(Some(cs))
      case (Some(ps), Some(cs)) =>
        if cs.subsetOf(ps) then Right(Some(cs))
        else Left(s"$axis: not a subset of the parent's $axis")

    def num(axis: String, p: Option[Int], c: Option[Int]): Either[String, Option[Int]] =
      (p, c) match
        case (_, None)            => Right(p)
        case (None, Some(cv))     => Right(Some(cv))
        case (Some(pv), Some(cv)) =>
          if cv <= pv then Right(Some(cv)) else Left(s"$axis: may only decrease")

    def ceiling(p: Option[String], c: Option[String]): Either[String, Option[String]] =
      (p, c) match
        case (_, None)        => Right(p)
        case (None, Some(cv)) =>
          if covers(cv).isEmpty then Left("verbCeiling: unknown verb") else Right(Some(cv))
        case (Some(pv), Some(cv)) =>
          if covers(cv).isEmpty then Left("verbCeiling: unknown verb")
          else if covers(cv).subsetOf(covers(pv)) then Right(Some(cv))
          else Left("verbCeiling: would widen the parent's verb coverage")

    // Expiry always clamps rather than refusing: a child asking to outlive its
    // parent is a mistake to correct, not an attack to reject, and refusing
    // would make "no expiry requested" an error under an expiring parent.
    val expiry = (parent.expiresAt, child.expiresAt) match
      case (Some(p), Some(c)) => Some(if c.isBefore(p) then c else p)
      case (Some(p), None)    => Some(p)
      case (None, c)          => c

    for
      roles <- set("roles", parent.roles, child.roles)
      dbs   <- set("databases", parent.databases, child.databases)
      pools <- set("pools", parent.pools, child.pools)
      tools <- set("tools", parent.tools, child.tools)
      vc    <- ceiling(parent.verbCeiling, child.verbCeiling)
      to    <- num("stmtTimeoutMs", parent.stmtTimeoutMs, child.stmtTimeoutMs)
      rows  <- num("maxRows", parent.maxRows, child.maxRows)
    yield TokenRestriction(
      roles = roles,
      databases = dbs,
      pools = pools,
      tools = tools,
      verbCeiling = vc,
      dropAdmin = parent.dropAdmin || child.dropAdmin,
      stmtTimeoutMs = to,
      maxRows = rows,
      expiresAt = expiry,
      branchOnly = parent.branchOnly || child.branchOnly
    )
