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

  /** Whether `clientId` may sign in: a client ID URL ([[ClientIdUrl.valid]]), on the allow-list
    * when one is set. The one rule of the authorization and token endpoints.
    */
  def admitsClient(clientId: String): Boolean =
    ClientIdUrl.valid(clientId) && (allowedClients.isEmpty || trusts(clientId))

  /** Whether the operator vouches for `clientId`: only when an allow-list is set and lists it, by
    * the comparison [[admitsClient]] makes. With no list any client ID is admitted, and its
    * redirect URI is only what a metadata document anyone can host lists, so before the user has
    * signed in an error goes to the client only when this holds (RFC 9700 4.11.2).
    */
  def trusts(clientId: String): Boolean = allowedClients.contains(clientId)

  /** Whether the `qod_oauth` cookie carries `Secure`: always but on an `http://` issuer, which the
    * boot admits on a loopback host only (Q18), where a browser would drop a `Secure` cookie.
    */
  def secureCookies: Boolean = issuer.startsWith("https://")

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
        s"it is ${quoted(raw.trim)}"
    )

  /** A loopback host as written (lowercase, never resolved): `localhost`, `127.x.x.x`, `[::1]`. */
  private[oauth] def isLoopbackHost(host: String): Boolean =
    host == "localhost" || host == "[::1]" || host.matches("127(\\.[0-9]{1,3}){3}")

  /** `text` as a refusal may quote it: quoted, unless it holds `@`. User info can hide in more
    * forms than one rule reads (`u:p@h`, `https://u:p/ss@h`, `https://u@h`), so such a value is
    * never printed, not even masked.
    */
  private def quoted(text: String): String =
    if text.contains('@') then "a value holding '@' (not shown)" else s"'$text'"

  private def clientsOf(raw: String): Either[String, List[String]] =
    val entries = raw.split(",").toList.map(_.trim).filter(_.nonEmpty)
    entries.find(e => !ClientIdUrl.valid(e)) match
      case Some(bad) =>
        Left(
          "QOD_MCP_OAUTH_ALLOWED_CLIENTS (quack-on-demand.mcp.oauth.allowedClients) holds " +
            s"${quoted(bad)}, which is not a client ID: each entry is the " +
            "https:// URL of a client's metadata document, such as " +
            "https://claude.ai/oauth/mcp-oauth-client-metadata"
        )
      case None => Right(entries.distinct)
