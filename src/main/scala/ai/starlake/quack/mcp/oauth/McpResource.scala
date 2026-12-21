package ai.starlake.quack.mcp.oauth

/** The MCP URL a request names, and later a grant (issue #496): bare `/mcp`, or `/mcp/t/<tenant
  * id>`. Clients write it as the OAuth `resource` and compare the protected resource document's
  * `resource` with it exactly, so each URL has one spelling: the tenant id as stored, lowercase.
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
    * which older ids may hold. A tenant whose id falls outside it keeps bare `/mcp`.
    */
  private val TenantSegment = "[a-z0-9][a-z0-9_-]{0,127}".r

  /** The tenant URL for a path segment, None when the segment is no tenant id. */
  def tenant(segment: String): Option[McpResource] =
    Option.when(TenantSegment.matches(segment))(Tenant(segment))

  /** The MCP URL a path names: exactly what [[McpResource.path]] renders. */
  def fromPath(path: String): Option[McpResource] =
    if path == "/mcp" then Some(Bare)
    else if path.startsWith("/mcp/t/") then tenant(path.stripPrefix("/mcp/t/"))
    else None
