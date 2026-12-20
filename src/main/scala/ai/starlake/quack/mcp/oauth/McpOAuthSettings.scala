package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.McpConfig

import java.util.Locale
import scala.util.Try

/** OAuth sign-in on MCP as the boot resolved it (issue #496): the issuer, written exactly as every
  * document and header names it (clients compare it as a string), and the operator's allow-list of
  * client IDs (empty: any client, behind the consent page).
  */
final case class McpOAuthSettings(issuer: String, allowedClients: List[String])

object McpOAuthSettings:

  /** None while OAuth is off; else the settings, or why the configuration cannot serve them. */
  def from(mcp: McpConfig, publicBaseUrl: String): Either[String, Option[McpOAuthSettings]] =
    if !mcp.oauth.enabled then Right(None)
    else if !mcp.enabled then
      Left(
        "QOD_MCP_OAUTH_ENABLED is on while QOD_MCP_ENABLED is off: OAuth sign-in serves the " +
          "MCP endpoint, so turn MCP on or OAuth off"
      )
    else
      for
        issuer  <- issuerOf(publicBaseUrl)
        clients <- clientsOf(mcp.oauth.allowedClients)
      yield Some(McpOAuthSettings(issuer, clients))

  /** The base URL as an issuer: an origin (scheme, host, optional port) with nothing after it.
    * `https`, or `http` on a loopback host; one trailing `/` is dropped.
    */
  private def issuerOf(raw: String): Either[String, String] =
    val value  = raw.trim.stripSuffix("/")
    val origin = Try(new java.net.URI(value)).toOption.filter { u =>
      u.isAbsolute && u.getHost != null && u.getRawUserInfo == null && u.getRawQuery == null &&
      u.getRawFragment == null && Option(u.getRawPath).forall(_.isEmpty) &&
      (u.getScheme == "https" || (u.getScheme == "http" && isLoopbackHost(u.getHost)))
    }
    origin
      .map(_ => value)
      .toRight(
        "QOD_MCP_OAUTH_ENABLED is on, so QOD_MGMT_PUBLIC_BASE_URL " +
          "(quack-on-demand.auth.management.publicBaseUrl) must be the manager's https:// " +
          "origin with no path, such as https://qod.example.com, or http:// on a loopback host " +
          s"for local testing; it is '${raw.trim}'"
      )

  /** A loopback host as written, never resolved: `localhost`, `127.x.x.x` or `[::1]`. */
  private[oauth] def isLoopbackHost(host: String): Boolean =
    val h = host.toLowerCase(Locale.ROOT)
    h == "localhost" || h == "[::1]" || h.matches("127(\\.[0-9]{1,3}){3}")

  private def clientsOf(raw: String): Either[String, List[String]] =
    val entries = raw.split(",").toList.map(_.trim).filter(_.nonEmpty)
    entries.find(e => !ClientIdUrl.valid(e)) match
      case Some(bad) =>
        Left(
          "QOD_MCP_OAUTH_ALLOWED_CLIENTS (quack-on-demand.mcp.oauth.allowedClients) holds " +
            s"'$bad', which is not a client ID: each entry is the https:// URL of a client's " +
            "metadata document, such as https://claude.ai/oauth/mcp-oauth-client-metadata"
        )
      case None => Right(entries.distinct)
