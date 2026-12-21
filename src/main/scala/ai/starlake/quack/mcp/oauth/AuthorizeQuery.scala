package ai.starlake.quack.mcp.oauth

/** An error the authorization endpoint redirects with once the redirect URI is trusted (RFC 6749
  * 4.1.2.1, RFC 8707 section 2): a fixed description each, in the characters RFC 6749 allows, so an
  * answer never quotes the request.
  */
enum AuthorizeError(val code: String, val description: String):
  case Repeated extends AuthorizeError("invalid_request", "a parameter is repeated")
  case ControlCharacter
      extends AuthorizeError("invalid_request", "a parameter holds a control character")
  case NoResponseType extends AuthorizeError("invalid_request", "response_type is required")
  case ResponseType
      extends AuthorizeError(
        "unsupported_response_type",
        "only the code response type is supported"
      )
  case ChallengeMethod
      extends AuthorizeError("invalid_request", "code_challenge_method must be S256")
  case Challenge
      extends AuthorizeError(
        "invalid_request",
        "code_challenge must be 43 to 128 characters of the PKCE alphabet"
      )
  case StateTooLong extends AuthorizeError("invalid_request", "state is longer than 512 characters")
  case Resource
      extends AuthorizeError("invalid_target", "the resource is not an MCP endpoint of this server")
  case TooLarge extends AuthorizeError("invalid_request", "the authorization request is too large")
  case TenantNotFound extends AuthorizeError("access_denied", "the tenant was not found")
  case TenantClosed
      extends AuthorizeError("access_denied", "the tenant does not accept this authorization")
  case SignInNotConfigured
      extends AuthorizeError("access_denied", "the tenant's sign-in is not configured")
  case SignInChanged
      extends AuthorizeError("access_denied", "the tenant's sign-in changed; start again")
  case NoAccount
      extends AuthorizeError("access_denied", "the account cannot sign in to this tenant")
  case IdpFailed extends AuthorizeError("access_denied", "sign-in at the identity provider failed")
  case Denied    extends AuthorizeError("access_denied", "the user denied the request")
  case Unavailable
      extends AuthorizeError(
        "temporarily_unavailable",
        "the authorization could not be recorded; try again"
      )

/** The query of `GET /oauth/authorize` read in the spec's order (issue #496). Step 1, before the
  * redirect URI is trusted, answers a page ([[client]], then [[redirectOf]] once the client's
  * metadata document is fetched); step 2 an [[AuthorizeError]] the endpoint redirects with
  * ([[request]]). A parameter is absent when it is missing or empty; `scope` and unknown parameters
  * are ignored, though none may be repeated (RFC 6749 3.1).
  */
object AuthorizeQuery:

  /** The query as http4s decodes it (`req.uri.query.pairs`). */
  type Pairs = Seq[(String, Option[String])]

  val MaxStateChars = 512

  /** Step 1's reading: the client, and the redirect URI when the request names one (OAuth 2.1 4.1.1
    * makes it optional when the client registered only one).
    */
  final case class ClientPart(clientId: String, redirectUri: Option[String])

  final case class Request(codeChallenge: String, resource: McpResource, state: Option[String])

  /** A failure of step 1: answered with an error page, never a redirect. */
  enum PageError(val text: String):
    case Client extends PageError("The request names no client, or names it more than once.")
    case Redirect
        extends PageError(
          "The request names a redirect URI more than once, or one holding a control character."
        )
    case ClientNotAllowed
        extends PageError(
          "This client cannot sign in here: its client ID must be the https URL of its " +
            "metadata document, on this server's list of clients when there is one."
        )
    case RedirectUnusable
        extends PageError(
          "The redirect URI must be https, an http URI on a loopback host or an app's own scheme."
        )
    case RedirectUnregistered
        extends PageError("The redirect URI is not one the client's metadata document lists.")
    case RedirectRequired
        extends PageError(
          "The request names no redirect URI, and the client's metadata document lists more " +
            "than one."
        )
    case Metadata(rule: String)
        extends PageError(s"The client's metadata document cannot be used: $rule.")

  private def values(pairs: Pairs, name: String): Seq[String] =
    pairs.collect { case (`name`, v) => v.getOrElse("") }

  /** The value of `name` when it is sent exactly once, not empty and free of control characters. */
  private def once(pairs: Pairs, name: String): Option[String] = values(pairs, name) match
    case Seq(v) if v.nonEmpty && !v.exists(Character.isISOControl) => Some(v)
    case _                                                         => None

  /** The redirect URI as the request names it: none when it is missing or sent once empty (RFC 6749
    * 3.1), the value when it is sent once free of control characters, else [[PageError.Redirect]].
    */
  private def redirectParam(pairs: Pairs): Either[PageError, Option[String]] =
    values(pairs, "redirect_uri") match
      case Seq() | Seq("")                             => Right(None)
      case Seq(v) if !v.exists(Character.isISOControl) => Right(Some(v))
      case _                                           => Left(PageError.Redirect)

  /** Step 1: the client and the redirect URI it names, if any. The metadata document and the
    * redirect URI the flow uses ([[redirectOf]]) follow in the route, which fetches.
    */
  def client(pairs: Pairs, settings: McpOAuthSettings): Either[PageError, ClientPart] =
    (once(pairs, "client_id"), redirectParam(pairs)) match
      case (None, _)                                      => Left(PageError.Client)
      case (_, Left(e))                                   => Left(e)
      case (Some(c), _) if !settings.admitsClient(c)      => Left(PageError.ClientNotAllowed)
      case (_, Right(Some(r))) if !RedirectUris.usable(r) => Left(PageError.RedirectUnusable)
      case (Some(c), Right(r))                            => Right(ClientPart(c, r))

  /** The redirect URI the rest of the flow uses, always a [[RedirectUris.usable]] one, given the
    * `redirect_uris` of the client's metadata document: a sent one when it is usable and the
    * document lists it ([[RedirectUris.registered]]); with none sent, the document's only entry
    * when it is usable (a document's own entries need only be absolute URLs), as OAuth 2.1 4.1.1
    * lets a client with one registered redirect URI leave it out, an entry listed twice counting
    * once. A document listing several requires the request to name one; an empty list, which
    * [[ClientMetadata.parse]] never answers, fails the document's `redirect_uris` rule.
    */
  def redirectOf(c: ClientPart, uris: List[String]): Either[PageError, String] =
    c.redirectUri match
      case Some(r) if !RedirectUris.usable(r) => Left(PageError.RedirectUnusable)
      case Some(r)                            =>
        Either.cond(RedirectUris.registered(r, uris), r, PageError.RedirectUnregistered)
      case None =>
        uris.distinct match
          case List(only) =>
            Either.cond(RedirectUris.usable(only), only, PageError.RedirectUnusable)
          case Nil => Left(PageError.Metadata(ClientMetadata.BadRedirectUris))
          case _   => Left(PageError.RedirectRequired)

  /** The client's `state` as every error redirect carries it back: when it was sent once. */
  def stateOf(pairs: Pairs): Option[String] = values(pairs, "state") match
    case Seq(v) if v.nonEmpty => Some(v)
    case _                    => None

  /** Step 2, once the redirect URI is trusted. */
  def request(pairs: Pairs, settings: McpOAuthSettings): Either[AuthorizeError, Request] =
    val names = pairs.map(_._1)
    if names.distinct.size != names.size then Left(AuthorizeError.Repeated)
    else if pairs.exists(_._2.exists(_.exists(Character.isISOControl))) then
      Left(AuthorizeError.ControlCharacter)
    else
      val p = pairs.collect { case (k, Some(v)) if v.nonEmpty => k -> v }.toMap
      if !p.contains("response_type") then Left(AuthorizeError.NoResponseType)
      else if !p.get("response_type").contains("code") then Left(AuthorizeError.ResponseType)
      else if !p.get("code_challenge_method").contains("S256") then
        Left(AuthorizeError.ChallengeMethod)
      else if !p.get("code_challenge").exists(validChallenge) then Left(AuthorizeError.Challenge)
      else if p.get("state").exists(_.length > MaxStateChars) then Left(AuthorizeError.StateTooLong)
      else
        resourceOf(p.get("resource"), settings)
          .toRight(AuthorizeError.Resource)
          .map(r => Request(p("code_challenge"), r, p.get("state")))

  /** RFC 7636 4.2: 43 to 128 characters of `A-Z a-z 0-9 - . _ ~`. */
  private def validChallenge(c: String): Boolean =
    c.length >= 43 && c.length <= 128 && c.forall(ch =>
      (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
        "-._~".indexOf(ch) >= 0
    )

  /** An absent resource is the bare URL; a present one is this issuer's `/mcp` or
    * `/mcp/t/<tenant id>`, read by [[McpResource.fromPath]] as written, never lowercased.
    */
  private def resourceOf(raw: Option[String], settings: McpOAuthSettings): Option[McpResource] =
    raw match
      case None                                           => Some(McpResource.Bare)
      case Some(r) if r.startsWith(settings.issuer + "/") =>
        McpResource.fromPath(r.drop(settings.issuer.length))
      case Some(_) => None

/** The redirects back to the client (RFC 6749 4.1.2 and 4.1.2.1, RFC 9207 `iss`). */
object McpOAuthRedirects:

  def code(redirectUri: String, code: String, state: Option[String], issuer: String): String =
    RedirectUris.withParams(
      redirectUri,
      List("code" -> code) ++ state.map("state" -> _) ++ List("iss" -> issuer)
    )

  def error(
      redirectUri: String,
      e: AuthorizeError,
      state: Option[String],
      issuer: String
  ): String =
    RedirectUris.withParams(
      redirectUri,
      List("error" -> e.code, "error_description" -> e.description) ++
        state.map("state" -> _) ++ List("iss" -> issuer)
    )
