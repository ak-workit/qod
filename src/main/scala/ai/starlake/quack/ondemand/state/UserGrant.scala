package ai.starlake.quack.ondemand.state

/** One row from `qodstate_user` viewed as a management-plane grant.
  *
  * `tenant = None` with kind `admin` is a superuser grant (a tenant-less `staff` grant is not).
  * Non-empty `tenant` is a tenant-scoped grant. `kind` is the account kind in `qodstate_user.kind`
  * (`admin` | `user` | `staff`); only `equalsIgnoreCase("admin")` carries management privileges.
  *
  * `matchedEmail` is the row's user name when it was matched by the email of the identity looked up
  * (`UserStore.grantsForIdentity`), None when it is the user name looked up. A lookup that leaves
  * it out for a row matched by email opens no session: the login then finds no row under the user
  * name (`AccountStanding.bind`).
  */
final case class UserGrant(
    tenant: Option[String],
    kind: String,
    matchedEmail: Option[String] = None
):
  /** [[UserKind.isSuperuser]] of this grant's row. */
  def isSuperuser: Boolean = UserKind.isSuperuser(tenant, kind)
