package ai.starlake.quack.mcp.oauth

import java.nio.charset.StandardCharsets.US_ASCII
import java.security.MessageDigest
import java.util.Base64

/** PKCE with S256 only (RFC 7636), the one method MCP's authorization spec allows. */
object Pkce:

  /** RFC 7636 4.1: 43 to 128 characters of `[A-Za-z0-9-._~]`. */
  def validVerifier(v: String): Boolean =
    v.length >= 43 && v.length <= 128 && v.forall(c =>
      (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
        "-._~".indexOf(c) >= 0
    )

  /** BASE64URL(SHA256(ASCII(verifier))), with no padding (RFC 7636 4.2). */
  def s256(verifier: String): String =
    Base64.getUrlEncoder.withoutPadding.encodeToString(
      MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(US_ASCII))
    )

  /** Whether `verifier` is well formed and its S256 is `challenge`, compared in constant time. */
  def matches(verifier: String, challenge: String): Boolean =
    validVerifier(verifier) &&
      MessageDigest.isEqual(s256(verifier).getBytes(US_ASCII), challenge.getBytes(US_ASCII))
