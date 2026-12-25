package ai.starlake.quack.edge.opa

import ai.starlake.quack.edge.TenantHostGuard
import ai.starlake.quack.mcp.oauth.ClientMetadataFetcher

import java.net.InetAddress

/** Where the manager may ask for a decision when the tenant's own `opaUrl` names the server: a host
  * on public addresses, or one listed in `QOD_OPA_PRIVATE_HOSTS` ([[TenantHostGuard]]). The
  * operator's `QOD_OPA_URL` is never put through it. The list is not the identity providers': a
  * host trusted for sign-in is not thereby one that tenants may post decisions to.
  */
final class TenantOpaGuard(
    privateHosts: String,
    resolve: String => Option[List[InetAddress]] = ClientMetadataFetcher.resolveLive
) extends TenantHostGuard(privateHosts, "OPA server", "QOD_OPA_PRIVATE_HOSTS", resolve)
