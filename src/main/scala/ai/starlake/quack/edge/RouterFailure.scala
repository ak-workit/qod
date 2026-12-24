package ai.starlake.quack.edge

/** Classified failure surface for [[FlightSqlRouter.execute]]. Each variant maps to a distinct
  * Arrow Flight `CallStatus` so clients can tell "wrong password" from "no access to this table"
  * from "unknown column" from "node crashed" without parsing the description text.
  *
  *   - [[ai.starlake.quack.edge.RouterFailure.AccessDenied AccessDenied]] -> `UNAUTHORIZED` (Arrow
  *     Flight's PERMISSION_DENIED): ACL gate denied, row-policy or column-policy rewriter denied.
  *   - [[ai.starlake.quack.edge.RouterFailure.NotFound NotFound]] -> `NOT_FOUND`: pool unknown,
  *     tenant-db unknown, table unknown.
  *   - [[ai.starlake.quack.edge.RouterFailure.BadRequest BadRequest]] -> `INVALID_ARGUMENT`: DuckDB
  *     parser / binder / constraint / conversion errors flow through here.
  *   - [[ai.starlake.quack.edge.RouterFailure.Unavailable Unavailable]] -> `UNAVAILABLE`: no
  *     compatible node, transient network failures after a retry exhausted, transaction-pinned node
  *     disappeared.
  *   - [[ai.starlake.quack.edge.RouterFailure.Internal Internal]] -> `INTERNAL`: every "this
  *     shouldn't happen" path. Surfaces as INTERNAL to the client; the description carries the
  *     diagnostic.
  *   - [[ai.starlake.quack.edge.RouterFailure.AlreadyExists AlreadyExists]] -> `ALREADY_EXISTS`: an
  *     admin CREATE statement targets a name that already exists (role, user, group).
  *   - [[ai.starlake.quack.edge.RouterFailure.TimedOut TimedOut]] -> `TIMED_OUT`: the statement ran
  *     past its time limit and was stopped on its node (GHSA-5px6-7m8w-p99q). Not retryable as is.
  *   - [[ai.starlake.quack.edge.RouterFailure.Cancelled Cancelled]] -> `CANCELLED`: the client
  *     asked for the statement to be stopped ([[FlightProducerImpl.cancelFlightInfo]]).
  *
  * The connector team asked for distinct status codes per failure shape (R12). Adding a kind label
  * rather than encoding it in the message prefix keeps the wire status code authoritative and
  * removes a parse-the-string anti-pattern at the producer layer.
  */
enum RouterFailure(val reason: String):
  /** `access` is the record of why, for the history row of a statement refused before it ran
    * ([[ai.starlake.quack.edge.authz.AccessLog]]): never part of the answer.
    */
  case AccessDenied(override val reason: String, access: Option[String] = None)
      extends RouterFailure(reason)
  case NotFound(override val reason: String)      extends RouterFailure(reason)
  case BadRequest(override val reason: String)    extends RouterFailure(reason)
  case Unavailable(override val reason: String)   extends RouterFailure(reason)
  case Internal(override val reason: String)      extends RouterFailure(reason)
  case AlreadyExists(override val reason: String) extends RouterFailure(reason)
  case TimedOut(override val reason: String)      extends RouterFailure(reason)
  case Cancelled(override val reason: String)     extends RouterFailure(reason)
