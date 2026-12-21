package ai.starlake.quack.mcp

import ai.starlake.quack.mcp.oauth.McpOAuthAuthenticator
import ai.starlake.quack.ondemand.auth.{PatAuthenticator, PatPrincipal}

/** What [[McpRoutes]] admits a bearer with. A personal access token is read without recording a
  * use, as McpRoutes may still refuse what it reads (a tenant URL admits only that tenant's
  * tokens), and its use is recorded once McpRoutes admits it. An OAuth access token is asked with
  * the absolute MCP URL the request came to, which its grant must name, and only while OAuth is on
  * (issue #496).
  */
trait McpCredentials:
  def pat(token: String): Option[PatPrincipal]
  def patUsed(patId: String): Unit

  /** The principal of OAuth access token `token` when its grant names `resource`, its use recorded;
    * None otherwise.
    */
  def oauth(token: String, resource: String): Option[PatPrincipal]

object McpCredentials:

  /** PATs resolved by `resolve`, recording no use, and no OAuth token: the protocol specs' seam. */
  def pats(resolve: String => Option[PatPrincipal]): McpCredentials =
    new McpCredentials {
      def pat(token: String): Option[PatPrincipal]                     = resolve(token)
      def patUsed(patId: String): Unit                                 = ()
      def oauth(token: String, resource: String): Option[PatPrincipal] = None
    }

  /** Main's: the PAT authenticator, and the OAuth authenticator while OAuth is on. */
  def live(pats: PatAuthenticator, oauthTokens: Option[McpOAuthAuthenticator]): McpCredentials =
    new McpCredentials {
      def pat(token: String): Option[PatPrincipal] = pats.resolveUnstamped(token)
      def patUsed(patId: String): Unit             = pats.markUsed(patId)
      def oauth(token: String, resource: String): Option[PatPrincipal] =
        oauthTokens.flatMap(_.admit(token, resource))
    }
