package ai.starlake.quack.ondemand.api

import ai.starlake.quack.ondemand.PoolSupervisor
import ai.starlake.quack.ondemand.state.RbacUser
import sttp.model.StatusCode

/** The caller of a profile route that acts on the caller's own `qodstate_user` row (the S3
  * credential routes, the OAuth grant routes of MCP). The row comes from the credential only
  * ([[RestCaller.resolve]]: a session's `(tenant, username)`, a PAT's owner), never from a request
  * field, so no such route can be aimed at another user. Every such route asks here, so a fix to
  * the check reaches them all.
  */
object ProfileCaller:

  /** The caller's own row, enabled. `noIdentity` (the route's own text) when the credential names
    * no row; [[AccountDisabled]] for a disabled one, since a session JWT outlives a disablement. It
    * reads the control plane: call it inside `IO.blocking`.
    */
  def ownRow(
      callers: RestCaller,
      sup: PoolSupervisor,
      token: Option[String],
      noIdentity: (StatusCode, ErrorResponse)
  ): Either[(StatusCode, ErrorResponse), RbacUser] =
    val row = callers.resolve(token) match
      case Right(RestCaller.Principal.Session(s)) =>
        sup.findUser(s.profile.tenant, s.profile.username)
      case Right(RestCaller.Principal.Pat(p)) => sup.findUserById(p.user.id)
      case Left(_)                            => None
    row match
      case None                  => Left(noIdentity)
      case Some(u) if !u.enabled => Left(AccountDisabled)
      case Some(u)               => Right(u)

  val AccountDisabled: (StatusCode, ErrorResponse) =
    StatusCode.Forbidden -> ErrorResponse("account_disabled", "this account is disabled")
