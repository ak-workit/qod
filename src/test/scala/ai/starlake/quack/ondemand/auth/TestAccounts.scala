package ai.starlake.quack.ondemand.auth

import ai.starlake.quack.edge.auth.AuthenticatedProfile
import ai.starlake.quack.ondemand.api.SessionTokenStore
import ai.starlake.quack.ondemand.state.AccountRow

/** Account rows for specs that open sessions without a user store. A spec about what ends a session
  * uses rows of its own.
  */
object TestAccounts:

  /** Every account exists, whatever its tenant and name, as one enabled row of `kind` that never
    * changes.
    */
  def everyone(kind: String = "admin"): AccountStanding =
    new AccountStanding(
      (tenant, name) => Some(AccountRow(s"${tenant.getOrElse("")}/$name", kind, true, "hash")),
      () => 0L
    )

  extension (tokens: SessionTokenStore)
    /** A session bound to its account's row in [[everyone]]. */
    def mintFor(profile: AuthenticatedProfile, scope: SessionScope): String =
      val read =
        everyone().readNow(profile.username, AccountStanding.rowsOf(profile, scope))
      tokens.mintWithScope(
        profile,
        scope,
        SessionTokenStore.SessionBinding(profile.username, read.digest.getOrElse("no-row"))
      )
