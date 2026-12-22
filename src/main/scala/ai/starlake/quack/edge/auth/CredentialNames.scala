package ai.starlake.quack.edge.auth

/** The prefixes QoD mints credentials under: personal access tokens and, for MCP's OAuth sign-in
  * (issue #496), access tokens, refresh tokens and authorization codes. A user name that is one is
  * never written to an audit row (a credential typed in the wrong field), and no new user takes
  * such a name, so a log line or an answer that names a user never reads as a credential.
  */
object CredentialNames:

  val Prefixes: List[String] = List("qod_pat_", "qod_oat_", "qod_ort_", "qod_oac_")

  /** Whether `value`, whitespace around it ignored, starts with one of [[Prefixes]]. */
  def isCredential(value: String): Boolean =
    val v = value.trim
    Prefixes.exists(v.startsWith)

  val ReservedNameRefusal: String =
    "a user name cannot start with qod_pat_, qod_oat_, qod_ort_ or qod_oac_ (credential prefixes)"
