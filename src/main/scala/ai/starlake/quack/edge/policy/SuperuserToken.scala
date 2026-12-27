package ai.starlake.quack.edge.policy

import ai.starlake.quack.edge.authz.{AccessLog, AuthzDecider, FunctionClass, FunctionClasses}
import ai.starlake.quack.edge.sql.FunctionCalls
import ai.starlake.quack.edge.FlightSqlRouter
import ai.starlake.quack.model.{PoolKey, StatementKind}
import ai.starlake.quack.ondemand.auth.TokenRestriction
import ai.starlake.quack.ondemand.branch.BranchNames
import ai.starlake.quack.ondemand.rbac.EffectiveSet
import ai.starlake.sql.SqlCommentStripper

/** What a superuser's personal access token may run. A node asks for no verdict on a superuser's
  * statement, so the `verbCeiling` and the `branchOnly` of such a token are held here, on the
  * statement's text. A tenant user's token is the node decision's to hold
  * ([[ai.starlake.quack.edge.authz.AuthzDecider]]).
  *
  *   - A ceiling of `RO`, and `branchOnly` on a pool that is no branch's: one statement, a read,
  *     that calls no function kept to superusers and none of [[NotReads]].
  *   - Any other ceiling: no statement of a kind it does not cover, in a batch either.
  */
object SuperuserToken:

  final case class Refusal(reason: String, rule: AccessLog.Rule)

  val ReadOnly: String = "this token may only read"

  /** What a read may not call beside the superuser-only functions: a sequence's next value, and the
    * functions that run a text as SQL.
    */
  private val NotReads = Set("nextval", "query", "mysql_query", "mysql_execute")

  /** Pragma names are left out: no read calls one. */
  private lazy val superuserOnly: Set[String] =
    FunctionClasses.all.collect {
      case (key, FunctionClass.Superuser) if key.tpe != "pragma" => key.name
    }.toSet

  /** Why `eff`, whose token `sql` is sent with, may not run it on `pool`, or None. */
  def refusal(
      eff: EffectiveSet,
      pool: PoolKey,
      sql: String,
      kindOf: String => StatementKind
  ): Option[Refusal] =
    eff.restriction.filter(_ => eff.user.isSuperuser && !eff.system).flatMap { token =>
      if token.readOnly then notARead(sql, kindOf, ReadOnly, AccessLog.Rule.TokenVerbCeiling)
      else
        val offBranch =
          if token.branchOnly && !BranchNames.isBranchPool(pool.pool) then
            notARead(sql, kindOf, WriteRequiresBranch, AccessLog.Rule.TokenBranchOnly)
          else None
        offBranch.orElse(token.verbCeiling.flatMap(overCeiling(sql, kindOf, _)))
    }

  private val WriteRequiresBranch: String =
    AuthzDecider.WriteRequiresBranch.stripPrefix("access denied: ")

  private def notARead(
      sql: String,
      kindOf: String => StatementKind,
      reason: String,
      rule: AccessLog.Rule
  ): Option[Refusal] =
    if !FlightSqlRouter.repeatable(kindOf(sql), sql) then Some(Refusal(reason, rule))
    else
      val scan = FunctionCalls.scan(sql)
      scan.calls
        .map(_.name)
        .find(f => superuserOnly(f) || NotReads(f))
        .map(f => Refusal(s"$reason; it may not call $f", rule))
        .orElse(Option.when(scan.truncated)(Refusal(reason, rule)))

  private def overCeiling(
      sql: String,
      kindOf: String => StatementKind,
      ceiling: String
  ): Option[Refusal] =
    val covered = TokenRestriction.covers(ceiling)
    val verbs   = SqlCommentStripper.splitStatements(sql).map(kindOf).collect {
      case StatementKind.Select => "Read"
      case StatementKind.Dml    => "Write"
      case StatementKind.Ddl    => "Ddl"
    }
    Option.unless(verbs.forall(covered))(
      Refusal(
        s"this token's verb ceiling ($ceiling) does not allow this statement",
        AccessLog.Rule.TokenVerbCeiling
      )
    )
