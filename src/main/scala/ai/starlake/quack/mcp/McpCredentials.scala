package ai.starlake.quack.mcp

import ai.starlake.quack.mcp.oauth.McpOAuthAuthenticator
import ai.starlake.quack.ondemand.auth.{PatAuthenticator, PatPrincipal}

/** What [[McpRoutes]] admits a bearer with. A personal access token is read without recording a
  * use, as McpRoutes may still refuse what it reads (a tenant URL admits only that tenant's
  * tokens), and its use is recorded once McpRoutes would admit it: [[patUsed]] answers whether it
  * was, and McpRoutes admits the token only when it was, since false means the token is no longer
  * live (revoked or expired since it was read). An OAuth access token is asked with the absolute
  * MCP URL the request came to, which its grant must name, and only while OAuth is on (issue #496).
  */
trait McpCredentials:
  def pat(token: String): Option[PatPrincipal]

  /** Record a use of the PAT `patId` read by [[pat]], and answer whether it was recorded: false
    * means the token is no longer live and must not be admitted.
    */
  def patUsed(patId: String): Boolean

  /** The principal of OAuth access token `token` when its grant names `resource`, its use recorded;
    * None otherwise.
    */
  def oauth(token: String, resource: String): Option[PatPrincipal]

object McpCredentials:

  /** PATs resolved by `resolve`, each admitted as read (its use recorded nowhere), and no OAuth
    * token: the protocol specs' seam.
    */
  def pats(resolve: String => Option[PatPrincipal]): McpCredentials =
    new McpCredentials {
      def pat(token: String): Option[PatPrincipal]                     = resolve(token)
      def patUsed(patId: String): Boolean                              = true
      def oauth(token: String, resource: String): Option[PatPrincipal] = None
    }

  /** Main's: the PAT authenticator, and the OAuth authenticator while OAuth is on. */
  def live(pats: PatAuthenticator, oauthTokens: Option[McpOAuthAuthenticator]): McpCredentials =
    new McpCredentials {
      def pat(token: String): Option[PatPrincipal] = pats.resolveUnstamped(token)
      def patUsed(patId: String): Boolean          = pats.markUsed(patId)
      def oauth(token: String, resource: String): Option[PatPrincipal] =
        oauthTokens.flatMap(_.admit(token, resource))
    }
