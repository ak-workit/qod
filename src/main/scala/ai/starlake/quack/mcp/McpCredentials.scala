package ai.starlake.quack.mcp

import ai.starlake.quack.ondemand.auth.{PatAuthenticator, PatPrincipal}

/** What [[McpRoutes]] admits a bearer with. A personal access token is read without recording a
  * use, as McpRoutes may still refuse what it reads (a tenant URL admits only that tenant's
  * tokens), and its use is recorded once McpRoutes admits it.
  */
trait McpCredentials:
  def pat(token: String): Option[PatPrincipal]
  def patUsed(patId: String): Unit

object McpCredentials:

  /** Tokens resolved by `resolve`, recording no use: the seam the protocol specs use. */
  def pats(resolve: String => Option[PatPrincipal]): McpCredentials =
    new McpCredentials {
      def pat(token: String): Option[PatPrincipal] = resolve(token)
      def patUsed(patId: String): Unit             = ()
    }

  /** Main's: the PAT authenticator, a token's use recorded once McpRoutes admits it. */
  def live(pats: PatAuthenticator): McpCredentials =
    new McpCredentials {
      def pat(token: String): Option[PatPrincipal] = pats.resolveUnstamped(token)
      def patUsed(patId: String): Unit             = pats.markUsed(patId)
    }
