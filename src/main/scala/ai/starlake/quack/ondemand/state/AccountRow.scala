package ai.starlake.quack.ondemand.state

/** What a console session depends on in its `qodstate_user` row
  * ([[ai.starlake.quack.ondemand.auth.AccountStanding]]), read in one statement so that it is never
  * half of one version of the row and half of the next.
  */
final case class AccountRow(id: String, kind: String, enabled: Boolean, passwordHash: String):
  override def toString: String = s"AccountRow($id,$kind,enabled=$enabled,passwordHash=***)"
