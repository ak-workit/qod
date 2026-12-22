package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.edge.BoundedBody
import io.circe.{parser, JsonObject}

import java.nio.charset.StandardCharsets.UTF_8
import scala.util.Try

/** A client's metadata document (CIMD) as the authorization endpoint uses it (issue #496): its
  * client ID, the redirect URIs a request may name, and its name, which the consent page shows as
  * secondary text.
  */
final case class ClientMetadata(
    clientId: String,
    redirectUris: List[String],
    clientName: Option[String]
)

object ClientMetadata:

  /** The largest document read (spec): the fetch stops past it. */
  val MaxBytes: Int = 5 * 1024

  // Each refusal names the rule, never what the document holds.
  val NotJson         = "the document is not a JSON object"
  val WrongClientId   = "the document's client_id is not the URL it was fetched from"
  val BadRedirectUris = "the document's redirect_uris is not a non-empty list of absolute URLs"
  val BadAuthMethod   =
    "the document's token_endpoint_auth_methods_supported, or else its token_endpoint_auth_method, " +
      "does not allow none"

  /** The document `body` fetched from `clientId`. Its nesting is checked before circe parses it, as
    * circe's failure quotes the text and its printer recurses per level.
    */
  def parse(clientId: String, body: String): Either[String, ClientMetadata] =
    if BoundedBody.nestsTooDeep(body.getBytes(UTF_8)) then Left(NotJson)
    else
      parser.parse(body).toOption.flatMap(_.asObject) match
        case None      => Left(NotJson)
        case Some(obj) =>
          val uris = obj("redirect_uris").flatMap(_.asArray).map(_.toList.map(_.asString))
          if !obj("client_id").flatMap(_.asString).contains(clientId) then Left(WrongClientId)
          else
            uris match
              case Some(list) if list.nonEmpty && list.forall(_.exists(absolute)) =>
                if !allowsNone(obj) then Left(BadAuthMethod)
                else
                  Right(
                    ClientMetadata(clientId, list.flatten, obj("client_name").flatMap(_.asString))
                  )
              case _ => Left(BadRedirectUris)

  /** Whether the client may use `none` at the token endpoint, the only method this server takes.
    * The list `token_endpoint_auth_methods_supported` decides when the document has one: a client
    * that names `none` among its methods negotiates it, as ChatGPT does, whose document declares
    * `private_key_jwt` as its method and lists `none` too. A value that is not a list of strings
    * naming `none` refuses. Without the list, `token_endpoint_auth_method` must be `none` or
    * absent.
    */
  private def allowsNone(obj: JsonObject): Boolean =
    obj("token_endpoint_auth_methods_supported") match
      case Some(methods) => methods.asArray.exists(_.exists(_.asString.contains("none")))
      case None          => obj("token_endpoint_auth_method").forall(_.asString.contains("none"))

  private def absolute(s: String): Boolean =
    Try(new java.net.URI(s)).toOption.exists(_.isAbsolute)
