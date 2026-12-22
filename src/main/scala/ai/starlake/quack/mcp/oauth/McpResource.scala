package ai.starlake.quack.mcp.oauth

/** The MCP URL a request names, and later a grant (issue #496): bare `/mcp`, or `/mcp/t/<tenant
  * id>`. Clients write it as the OAuth `resource` and compare the protected resource document's
  * `resource` with it exactly, so the tenant segment has one spelling: the tenant id as stored,
  * lowercase, read as sent. The fixed segments (`mcp`, `t`, the discovery prefix) are matched
  * decoded, as every route's are, so `/%6dcp/t/acme` names the same resource as `/mcp/t/acme`.
  */
enum McpResource:
  case Bare
  case Tenant(id: String)

  /** The URL path, after the issuer. */
  def path: String = this match
    case Bare       => "/mcp"
    case Tenant(id) => s"/mcp/t/$id"

object McpResource:

  /** A tenant id in a URL: what new tenant ids are (lowercase letters and digits) plus `_` and `-`,
    * which older ids may hold. A tenant whose id falls outside it has no tenant URL: its users
    * reach bare `/mcp` with a personal access token only, since the bare URL's tenant page refuses
    * such an id too ("No tenant has this id."), so they cannot sign in with OAuth.
    */
  private val TenantSegment = "[a-z0-9][a-z0-9_-]{0,127}".r

  /** The tenant URL for a path segment, None when the segment is no tenant id. */
  def tenant(segment: String): Option[McpResource] =
    Option.when(TenantSegment.matches(segment))(Tenant(segment))

  /** The tenant URL whose path is `path` (`/mcp/t/<id>` or the protected resource document's,
    * matched by the caller), read from its last segment as sent, never decoded, so the tenant
    * segment has one spelling: `/mcp/t/%61cme` is no URL of `acme`, and a grant naming
    * `/mcp/t/acme` is never reached through it (issue #496). The segments before it are the
    * caller's route match, which decodes them as usual: `/%6dcp/t/acme` reaches here and names
    * `acme`'s resource, the same one as `/mcp/t/acme`. A path ending in a slash names no tenant:
    * its last segment is empty (`/mcp/t/`), though http4s keeps only the segments before it.
    */
  def tenantIn(path: org.http4s.Uri.Path): Option[McpResource] =
    if path.endsWithSlash then None
    else path.segments.lastOption.flatMap(s => tenant(s.encoded))

  /** The MCP URL a path names: exactly what [[McpResource.path]] renders. */
  def fromPath(path: String): Option[McpResource] =
    if path == "/mcp" then Some(Bare)
    else if path.startsWith("/mcp/t/") then tenant(path.stripPrefix("/mcp/t/"))
    else None
