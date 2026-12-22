package ai.starlake.quack.edge.auth

import ai.starlake.quack.mcp.oauth.OAuthTokens
import ai.starlake.quack.ondemand.state.PatStore

/** The prefixes QoD mints credentials under: personal access tokens and, for MCP's OAuth sign-in
  * (issue #496), access tokens, refresh tokens and authorization codes. A user name that is one is
  * never written to an audit row (a credential typed in the wrong field), and no new user takes
  * such a name, so a log line or an answer that names a user never reads as a credential.
  */
object CredentialNames:

  /** Read from where each credential is minted, so a prefix added there is covered here too. */
  val Prefixes: List[String] = PatStore.TokenPrefix :: OAuthTokens.Prefixes

  /** Whether `value`, whitespace around it ignored, starts with one of [[Prefixes]]. */
  def isCredential(value: String): Boolean =
    val v = value.trim
    Prefixes.exists(v.startsWith)

  /** The refusal of a new user so named, listing [[Prefixes]]; it names no value. */
  val ReservedNameRefusal: String =
    s"a user name cannot start with ${Prefixes.init.mkString(", ")} or ${Prefixes.last} " +
      "(credential prefixes)"
