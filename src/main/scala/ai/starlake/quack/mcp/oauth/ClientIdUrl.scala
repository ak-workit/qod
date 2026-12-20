package ai.starlake.quack.mcp.oauth

import scala.util.Try

/** A client ID as the MCP authorization spec's Client ID Metadata Documents define it: the https
  * URL of the client's own metadata document, lowercase scheme, with a path other than `/`, no `.`
  * or `..` segment, no user info, no query and no fragment. Client IDs are compared later as exact
  * strings, so the rule admits one spelling and normalizes nothing.
  */
object ClientIdUrl:

  def valid(s: String): Boolean =
    Try(new java.net.URI(s)).toOption.exists { u =>
      val path = Option(u.getRawPath).getOrElse("")
      u.isAbsolute && u.getScheme == "https" && u.getHost != null && u.getRawUserInfo == null &&
      u.getRawQuery == null && u.getRawFragment == null && path.length > 1 &&
      !path.split("/", -1).exists(seg => seg == "." || seg == "..")
    }
