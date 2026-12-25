package ai.starlake.quack.edge.auth

import ai.starlake.quack.edge.TenantHostGuard
import ai.starlake.quack.mcp.oauth.ClientMetadataFetcher

import java.net.InetAddress

/** Where the manager may fetch from for an identity provider a tenant admin chose: a host on public
  * addresses, or one listed in `QOD_AUTH_PRIVATE_ISSUER_HOSTS` ([[TenantHostGuard]]). The
  * operator's own providers are never put through it.
  */
final class TenantIssuerGuard(
    privateHosts: String,
    resolve: String => Option[List[InetAddress]] = ClientMetadataFetcher.resolveLive
) extends TenantHostGuard(
      privateHosts,
      "identity provider",
      "QOD_AUTH_PRIVATE_ISSUER_HOSTS",
      resolve
    )
