package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.McpConfig

import scala.util.Try

/** OAuth sign-in on MCP as the boot resolved it (issue #496): the issuer, written exactly as every
  * document and header names it (clients compare it as a string), and the operator's allow-list of
  * client IDs (empty: any client, behind the consent page).
  */
final case class McpOAuthSettings(issuer: String, allowedClients: List[String]):

  /** The absolute URL of MCP URL `r` (RFC 8707's resource): what a grant names and the protected
    * resource document announces.
    */
  def resourceOf(r: McpResource): String = issuer + r.path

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

  /** The base URL as an issuer, after `trim` and dropping one trailing `/`: admitted only when it
    * is written exactly as `<scheme>://<host>` or `<scheme>://<host>:<port>`, with nothing after
    * it. The scheme is `https`, or `http` on a loopback host ([[isLoopbackHost]]), in lowercase;
    * the authority passes [[UrlAuthority.isCanonical]] (a lowercase host not ending in `.`, no user
    * info, no `:` without a port, a port in 1..65535 other than the scheme's default with no
    * leading zero).
    */
  private def issuerOf(raw: String): Either[String, String] =
    val value     = raw.trim.stripSuffix("/")
    val canonical = Try(new java.net.URI(value)).toOption.exists { u =>
      val loopback = Option(u.getHost).exists(isLoopbackHost)
      (u.getScheme == "https" || (u.getScheme == "http" && loopback)) &&
      UrlAuthority.isCanonical(u) && value == s"${u.getScheme}://${u.getRawAuthority}"
    }
    Either.cond(
      canonical,
      value,
      "QOD_MCP_OAUTH_ENABLED is on, so QOD_MGMT_PUBLIC_BASE_URL " +
        "(quack-on-demand.auth.management.publicBaseUrl) must be the manager's https:// " +
        "origin with no path, such as https://qod.example.com, or http:// on a loopback host " +
        "for local testing, written in its one form (a lowercase host not ending in '.', a " +
        "port only when it is not the scheme's default, in 1..65535 with no leading zero); " +
        s"it is '${withUserInfoMasked(raw.trim)}'"
    )

  /** A loopback host as written (lowercase, never resolved): `localhost`, `127.x.x.x`, `[::1]`. */
  private[oauth] def isLoopbackHost(host: String): Boolean =
    host == "localhost" || host == "[::1]" || host.matches("127(\\.[0-9]{1,3}){3}")

  /** `text` with the user info of its authority shown as `***`. The authority starts after the
    * text's first `/` when a second `/` follows it and ends at the next `/`, `?` or `#`; whatever
    * it holds before its last `@` is replaced. Read from the raw text with a regex, so a value
    * java.net.URI cannot parse is masked too.
    */
  private def withUserInfoMasked(text: String): String =
    text.replaceFirst("^([^/]*//)[^/?#]*@", "$1***@")

  private def clientsOf(raw: String): Either[String, List[String]] =
    val entries = raw.split(",").toList.map(_.trim).filter(_.nonEmpty)
    entries.find(e => !ClientIdUrl.valid(e)) match
      case Some(bad) =>
        Left(
          "QOD_MCP_OAUTH_ALLOWED_CLIENTS (quack-on-demand.mcp.oauth.allowedClients) holds " +
            s"'${withUserInfoMasked(bad)}', which is not a client ID: each entry is the " +
            "https:// URL of a client's metadata document, such as " +
            "https://claude.ai/oauth/mcp-oauth-client-metadata"
        )
      case None => Right(entries.distinct)
