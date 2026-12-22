package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.RestLimitsConfig
import ai.starlake.quack.edge.BoundedBody
import ai.starlake.quack.edge.auth.{AuthFailure, AuthenticatedProfile}
import ai.starlake.quack.mcp.oauth.McpOAuthRequestCodec.BlobError
import ai.starlake.quack.ondemand.auth.ManagementAuthMode
import ai.starlake.quack.ondemand.state.OAuthGrantStore.{Approved, NewGrant}
import cats.effect.IO
import com.typesafe.scalalogging.LazyLogging
import org.http4s.dsl.io.*
import org.http4s.headers.Connection
import org.http4s.{Header, HttpRoutes, MediaType, Request, Response, ResponseCookie, Status}
import org.typelevel.ci.CIString

import java.sql.SQLException
import java.util.Locale
import scala.concurrent.duration.*

/** The authorization endpoint of OAuth on MCP and its pages (issue #496), mounted beside `/mcp` and
  * the token routes, outside the API guard, only while OAuth is on; anonymous, like the console's
  * login. In the spec's order:
  *
  *   1. `GET /oauth/authorize` reads the client and the redirect URI it names, if any, fetches the
  *      client's metadata document and settles the redirect URI against it
  *      ([[AuthorizeQuery.redirectOf]]: the one named, when the document lists it, or the
  *      document's only one when none is named). Until then every failure is a page, never a
  *      redirect (RFC 6749 4.1.2.1). After it and until the user has signed in, a failure goes back
  *      to the client with a fixed description, its `state` and `iss` only when the allow-list
  *      lists the client ([[McpOAuthSettings.trusts]]), else it is a page: with an empty allow-list
  *      a redirect URI is whatever a metadata document anyone can host lists, and the issuer must
  *      not send an anonymous visitor there (RFC 9700 4.11.2; see `beforeSignIn`). Once the user
  *      has signed in, a refusal always goes back to the client.
  *   2. The request is signed into a pending blob ([[McpOAuthRequestCodec]]); nothing is stored.
  *   3. The bare MCP URL asks for the tenant (`POST /oauth/tenant`); `/mcp/t/<id>` names it.
  *   4. A `db` tenant shows the password page (`POST /oauth/login`, the console's own chain); an
  *      OIDC tenant goes to its provider through the console's callback, with the blob in the state
  *      (`AuthHandlers.mcpSsoStart`, passed in as `ssoStart`).
  *   5. After the sign-in ([[McpOAuthSignIn]]): `GET /oauth/consent` with the signed-in blob and
  *      the `qod_oauth` cookie that binds it to the browser that signed in.
  *   6. `POST /oauth/consent` denies (`access_denied`) or approves: the grant and its code in one
  *      transaction under the tenant's lock, then the code, `state` and `iss` to the client.
  *
  * The three form POSTs (tenant, login, consent) answer a 403 page, before anything else, when the
  * request came from another origin than the issuer ([[McpOAuthAuthorizeRoutes.foreignPost]]):
  * `SameSite=Lax` sends the `qod_oauth` cookie on a POST from a same-site page too.
  *
  * A redirect answers 302 after a GET and 303 after a POST, with `no-store` and `no-referrer`. A
  * browser applies the page's `form-action` to every hop of the redirect chain a form POST starts,
  * the client's own later redirects included, so after a POST one to an http(s) redirect URI is a
  * page that goes on by itself ([[McpOAuthPages.returnTo]]), and only one to an app's own scheme,
  * which the page's `form-action` names, a 303; see `afterForm`. A form is read under the limits of
  * a core public route, refused unread when chunked, not a form or too large. A failure of a
  * backend (the grant store, the tenant lookup) answers a 503 page, and at approve the client's
  * `temporarily_unavailable`, logged by its class and SQL state only.
  */
final class McpOAuthAuthorizeRoutes(
    settings: McpOAuthSettings,
    codec: McpOAuthRequestCodec,
    metadataOf: String => Either[String, ClientMetadata],
    tenants: McpOAuthTenants,
    signIn: McpOAuthSignIn,
    password: (String, String, String) => Either[AuthFailure, AuthenticatedProfile],
    ssoStart: (String, String, Option[String]) => Either[AuthorizeError, (String, ResponseCookie)],
    approve: (NewGrant, String) => Approved,
    consentAudit: McpOAuthConsentAudit,
    limits: RestLimitsConfig
) extends LazyLogging:

  def routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
    case req @ GET -> Root / "oauth" / "authorize" => guarded("authorize")(authorize(req))
    case req @ POST -> Root / "oauth" / "tenant"   =>
      fromOwnPages(req)(withForm(req)(f => guarded("tenant")(tenantPosted(req, f))))
    case req @ POST -> Root / "oauth" / "login" =>
      fromOwnPages(req)(withForm(req)(f => guarded("login")(login(f))))
    case req @ GET -> Root / "oauth" / "consent"  => guarded("consent")(consentPage(req))
    case req @ POST -> Root / "oauth" / "consent" =>
      fromOwnPages(req)(withForm(req)(f => guarded("consent")(consentPosted(req, f))))
    case req @ GET -> Root / "oauth" / "error" =>
      IO.pure(
        McpOAuthPages.error(
          Status.BadRequest,
          McpOAuthPages.errorText(req.uri.query.params.getOrElse("reason", ""))
        )
      )
    case GET -> Root / "oauth" / "static" / "oauth.css" => IO.pure(McpOAuthPages.stylesheet)
  }

  // ---- step 1 and 2: the request ----

  private def authorize(req: Request[IO]): IO[Response[IO]] =
    val pairs = req.uri.query.pairs
    AuthorizeQuery.client(pairs, settings) match
      case Left(e)  => IO.pure(McpOAuthPages.error(Status.BadRequest, e.text))
      case Right(c) =>
        IO.blocking(metadataOf(c.clientId)).flatMap {
          case Left(rule) =>
            IO.pure(
              McpOAuthPages.error(Status.BadRequest, AuthorizeQuery.PageError.Metadata(rule).text)
            )
          case Right(md) =>
            AuthorizeQuery.redirectOf(c, md.redirectUris) match
              case Left(e)            => IO.pure(McpOAuthPages.error(Status.BadRequest, e.text))
              case Right(redirectUri) =>
                // The redirect URI is settled from here: an error goes back to this one, whether
                // the request named it or the document did, when the allow-list lists the client.
                AuthorizeQuery.request(pairs, settings) match
                  case Left(e) if settings.trusts(c.clientId) =>
                    IO.pure(
                      redirect(
                        McpOAuthRedirects
                          .error(redirectUri, e, AuthorizeQuery.stateOf(pairs), settings.issuer),
                        afterPost = false
                      )
                    )
                  case Left(e)  => IO.pure(refusalPage(e))
                  case Right(r) =>
                    val p = PendingRequest(
                      clientId = c.clientId,
                      clientName = md.clientName.flatMap(PendingRequest.nameShown),
                      redirectUri = redirectUri,
                      codeChallenge = r.codeChallenge,
                      clientState = r.state,
                      resource = r.resource.path,
                      tenant = Some(r.resource).collect { case McpResource.Tenant(t) => t },
                      nonce = McpOAuthRequestCodec.freshNonce(),
                      issuedAtMs = codec.now()
                    )
                    signed(p, afterPost = false) { blob =>
                      p.tenant match
                        case None =>
                          IO.pure(McpOAuthPages.tenant(blob, p.clientHost, None, formTo(p)))
                        case Some(t) => signInAt(req, p, blob, t, afterPost = false)
                    }
        }

  /** `p` signed, or `invalid_request` ([[beforeSignIn]]) when the blob would pass its cap. */
  private def signed(p: PendingRequest, afterPost: Boolean)(
      next: String => IO[Response[IO]]
  ): IO[Response[IO]] =
    val blob = codec.signPending(p)
    if blob.length > McpOAuthRequestCodec.MaxPendingChars then
      IO.pure(beforeSignIn(p, AuthorizeError.TooLarge, afterPost))
    else next(blob)

  // ---- step 3 and 4: the tenant and its sign-in ----

  private def signInAt(
      req: Request[IO],
      p: PendingRequest,
      blob: String,
      tenant: String,
      afterPost: Boolean
  ): IO[Response[IO]] =
    IO.blocking(tenants.check(tenant)).flatMap {
      case TenantCheck.Open(ManagementAuthMode.Db) =>
        IO.pure(
          McpOAuthPages.password(blob, p.clientHost, tenant, None, Status.Ok, formTo(p), None)
        )
      case TenantCheck.Open(ManagementAuthMode.Oidc) =>
        IO.blocking(ssoStart(tenant, blob, forwardedProto(req))).map {
          case Left(e)                        => beforeSignIn(p, e, afterPost)
          case Right((location, stateCookie)) =>
            // From a form's POST the page's form-action would refuse a redirect to the
            // provider, so a page goes on by itself.
            if afterPost then McpOAuthPages.continueTo(location).addCookie(stateCookie)
            else redirect(location, afterPost = false).addCookie(stateCookie)
        }
      case TenantCheck.Unknown =>
        IO.pure(beforeSignIn(p, AuthorizeError.TenantNotFound, afterPost))
      case TenantCheck.Closed =>
        IO.pure(beforeSignIn(p, AuthorizeError.TenantClosed, afterPost))
      case TenantCheck.Misconfigured =>
        IO.pure(beforeSignIn(p, AuthorizeError.SignInNotConfigured, afterPost))
    }

  private def tenantPosted(req: Request[IO], form: Map[String, String]): IO[Response[IO]] =
    pendingOf(form) { p =>
      if p.tenant.isDefined || !p.mcpResource.contains(McpResource.Bare) then
        IO.pure(McpOAuthPages.blobError(BlobError.Invalid))
      else
        val typed = form.getOrElse("tenant", "").trim.toLowerCase(Locale.ROOT)
        val again = McpOAuthPages.tenant(
          form("request"),
          p.clientHost,
          Some(McpOAuthPages.NoSuchTenant),
          formTo(p)
        )
        if McpResource.tenant(typed).isEmpty then IO.pure(again)
        else
          IO.blocking(tenants.check(typed)).flatMap {
            case TenantCheck.Unknown => IO.pure(again)
            case _                   =>
              val named = p.copy(tenant = Some(typed))
              signed(named, afterPost = true)(blob =>
                signInAt(req, named, blob, typed, afterPost = true)
              )
          }
    }

  private def login(form: Map[String, String]): IO[Response[IO]] =
    pendingOf(form) { p =>
      p.tenant match
        case None    => IO.pure(McpOAuthPages.blobError(BlobError.Invalid))
        case Some(t) =>
          def again(notice: String, status: Status = Status.Ok, console: Boolean = false) =
            McpOAuthPages.password(
              form("request"),
              p.clientHost,
              t,
              Some(notice),
              status,
              formTo(p),
              Option.when(console)(t)
            )
          IO.blocking(tenants.check(t)).flatMap {
            case TenantCheck.Open(ManagementAuthMode.Db) =>
              val user = form.getOrElse("username", "")
              val pass = form.getOrElse("password", "")
              if user.isEmpty || pass.isEmpty then IO.pure(again(McpOAuthPages.EnterBoth))
              else
                IO.blocking(password(t, user, pass)).flatMap {
                  case Left(AuthFailure.PasswordChangeRequired) =>
                    IO.pure(again(McpOAuthPages.MustChange, console = true))
                  case Left(AuthFailure.AccountLocked)      => IO.pure(again(McpOAuthPages.Locked))
                  case Left(AuthFailure.TooManyAttempts(_)) =>
                    IO.pure(again(McpOAuthPages.TooMany, Status.TooManyRequests))
                  case Left(AuthFailure.Unavailable) =>
                    IO.pure(again(McpOAuthPages.UnavailableText, Status.ServiceUnavailable))
                  case Left(_)        => IO.pure(again(McpOAuthPages.WrongPassword))
                  case Right(profile) =>
                    IO.blocking(signIn.afterPassword(p, t, profile)).map(toConsent(p, _))
                }
            // No password has verified yet: the refusals before sign-in.
            case TenantCheck.Open(_) =>
              IO.pure(beforeSignIn(p, AuthorizeError.SignInChanged, true))
            case TenantCheck.Closed =>
              IO.pure(beforeSignIn(p, AuthorizeError.TenantClosed, true))
            case TenantCheck.Unknown =>
              IO.pure(beforeSignIn(p, AuthorizeError.TenantNotFound, true))
            case TenantCheck.Misconfigured =>
              IO.pure(beforeSignIn(p, AuthorizeError.SignInNotConfigured, true))
          }
    }

  /** After a password sign-in: the consent page, with the cookie its nonce binds, or where
    * [[McpOAuthSignIn]] sends a refusal (the client's redirect URI, or the error page).
    */
  private def toConsent(p: PendingRequest, next: McpOAuthSignIn.Next): Response[IO] =
    val r = afterForm(p, next.location)
    next.cookieNonce.fold(r)(n => r.addCookie(McpOAuthCookie.http4s(n, settings.secureCookies)))

  // ---- step 5 and 6: consent ----

  private def consentPage(req: Request[IO]): IO[Response[IO]] =
    req.uri.query.pairs.collect { case ("request", v) => v.getOrElse("") } match
      case Seq(blob) =>
        signedOf(req, blob)(s => IO.pure(McpOAuthPages.consent(blob, s, formTo(s.request))))
      case _ => IO.pure(McpOAuthPages.blobError(BlobError.Invalid))

  private def consentPosted(req: Request[IO], form: Map[String, String]): IO[Response[IO]] =
    signedOf(req, form.getOrElse("request", "")) { s =>
      val p       = s.request
      val access  = form.get("access").filter(a => a == "RO" || a == "RW")
      val cleared = McpOAuthCookie.cleared(settings.secureCookies)
      form.get("decision") match
        case Some("deny") =>
          IO.blocking(consentAudit.denied(s, access.getOrElse("RO")))
            .as(back(p, AuthorizeError.Denied, afterPost = true).addCookie(cleared))
        case Some("approve") =>
          (access, p.mcpResource) match
            case (Some(a), Some(resource)) =>
              val grant = NewGrant(
                s.userId,
                s.tenant,
                p.clientId,
                p.clientHost,
                p.clientName,
                p.redirectUri,
                settings.resourceOf(resource),
                a
              )
              // Only the approve call's failure is the client's temporarily_unavailable. Once a
              // code is issued it goes back to the client with `qod_oauth` cleared, whatever the
              // audit write does: an answer without it would leave the cookie, and Back then
              // Approve would write a second grant.
              IO.blocking(approve(grant, p.codeChallenge)).attempt.flatMap {
                case Left(e) =>
                  logFailure("approve", e)
                    .as(back(p, AuthorizeError.Unavailable, true).addCookie(cleared))
                case Right(Approved.Issued(g, code)) =>
                  IO.blocking(consentAudit.approved(g)).attempt.flatMap { audited =>
                    audited.left.toOption
                      .fold(IO.unit)(logFailure("approve audit", _))
                      .as(
                        afterForm(
                          p,
                          McpOAuthRedirects
                            .code(p.redirectUri, code, p.clientState, settings.issuer)
                        ).addCookie(cleared)
                      )
                  }
                case Right(Approved.TenantClosed) =>
                  IO.pure(back(p, AuthorizeError.TenantClosed, true).addCookie(cleared))
                case Right(Approved.UserGone) =>
                  IO.pure(back(p, AuthorizeError.NoAccount, true).addCookie(cleared))
              }
            case _ => IO.pure(McpOAuthPages.blobError(BlobError.Invalid))
        case _ => IO.pure(McpOAuthPages.blobError(BlobError.Invalid))
    }

  /** The signed-in blob, when it verifies, agrees with itself and the request's `qod_oauth` cookie
    * holds the nonce whose digest the blob carries (the consent belongs to the browser that signed
    * in, and the cookie is the POST's CSRF check).
    */
  private def signedOf(req: Request[IO], blob: String)(
      next: SignedIn => IO[Response[IO]]
  ): IO[Response[IO]] =
    codec.signedIn(blob) match
      case Left(e)                                          => IO.pure(McpOAuthPages.blobError(e))
      case Right(s) if !s.request.tenant.contains(s.tenant) =>
        IO.pure(McpOAuthPages.blobError(BlobError.Invalid))
      case Right(s) if !McpOAuthCookie.matches(cookieOf(req), s.cookieDigest) =>
        IO.pure(McpOAuthPages.error(Status.Forbidden, McpOAuthPages.OtherBrowserText))
      case Right(s) => next(s)

  // ---- shared ----

  private def pendingOf(form: Map[String, String])(
      next: PendingRequest => IO[Response[IO]]
  ): IO[Response[IO]] =
    form.get("request").map(codec.pending) match
      case None           => IO.pure(McpOAuthPages.blobError(BlobError.Invalid))
      case Some(Left(e))  => IO.pure(McpOAuthPages.blobError(e))
      case Some(Right(p)) => next(p)

  /** The client's redirect URI with error `e`: a 302 after a GET, `afterForm` after a POST. */
  private def back(p: PendingRequest, e: AuthorizeError, afterPost: Boolean): Response[IO] =
    val location = signIn.redirectError(p, e).location
    if afterPost then afterForm(p, location) else redirect(location, afterPost = false)

  /** A refusal reached before the user has signed in: [[back]] only for a client the allow-list
    * lists, else [[refusalPage]]. RFC 9700 4.11.2: an authorization server redirects automatically
    * only to a redirect URI it trusts, and authenticates the user first; with an empty allow-list
    * any client is admitted, so an attacker's document could name any URI.
    */
  private def beforeSignIn(p: PendingRequest, e: AuthorizeError, afterPost: Boolean): Response[IO] =
    if settings.trusts(p.clientId) then back(p, e, afterPost) else refusalPage(e)

  /** This server's page for error `e`: its fixed description, no `Location`, and the status its
    * code reads as (403 for `access_denied`, 503 for `temporarily_unavailable` and `server_error`,
    * else 400).
    */
  private def refusalPage(e: AuthorizeError): Response[IO] =
    val status = e.code match
      case "access_denied"                            => Status.Forbidden
      case "temporarily_unavailable" | "server_error" => Status.ServiceUnavailable
      case _                                          => Status.BadRequest
    McpOAuthPages.error(status, e.description)

  /** `serve`, unless the POST came from another origin than the issuer: then a 403 page, before the
    * body is read, an audit row written, a password checked or a grant made.
    */
  private def fromOwnPages(req: Request[IO])(serve: => IO[Response[IO]]): IO[Response[IO]] =
    def values(name: String) =
      req.headers.get(CIString(name)).fold(List.empty[String])(_.toList.map(_.value))
    if McpOAuthAuthorizeRoutes.foreignPost(
        values("Sec-Fetch-Site"),
        values("Origin"),
        settings.issuer
      )
    then
      IO.pure(
        McpOAuthPages
          .error(Status.Forbidden, McpOAuthPages.ForeignPostText)
          .putHeaders(Connection.close)
      )
    else IO.defer(serve)

  /** The one answer of a form POST that leads to `location`. A location of this server's own pages
    * (the consent page, the error page) is a path under `/oauth/`, which the page's `form-action
    * 'self'` allows: a 303. Any other location is `p`'s redirect URI with its query (a usable
    * redirect URI is absolute, so it never starts with `/`): a 303 when it is on an app's own
    * scheme, which the page's `form-action` then lists (`formTo`), so the click still opens the
    * app; for http(s), [[McpOAuthPages.returnTo]], a page that goes on by itself, as a browser
    * would hold the client's own later redirects to the page's `form-action`.
    */
  private def afterForm(p: PendingRequest, location: String): Response[IO] =
    if !location.startsWith("/oauth/") && formTo(p).isEmpty then
      McpOAuthPages.returnTo(location, p.clientHost)
    else redirect(location, afterPost = true)

  /** The source a page's `form-action` names for `p`'s redirect URI: its scheme for an app's own
    * scheme, None for http(s) (`afterForm` then answers the return page in place of a redirect).
    */
  private def formTo(p: PendingRequest): Option[String] =
    RedirectUris.formActionSource(p.redirectUri)

  private def redirect(location: String, afterPost: Boolean): Response[IO] =
    Response[IO](if afterPost then Status.SeeOther else Status.Found).putHeaders(
      Header.Raw(CIString("Location"), location),
      Header.Raw(CIString("Cache-Control"), "no-store"),
      Header.Raw(CIString("Pragma"), "no-cache"),
      Header.Raw(CIString("Referrer-Policy"), "no-referrer")
    )

  private def forwardedProto(req: Request[IO]): Option[String] =
    req.headers.get(CIString("X-Forwarded-Proto")).map(_.head.value)

  private def cookieOf(req: Request[IO]): Option[String] =
    req.cookies.find(_.name == McpOAuthCookie.Name).map(_.content)

  private def withForm(req: Request[IO])(
      serve: Map[String, String] => IO[Response[IO]]
  ): IO[Response[IO]] =
    def unread(status: Status, text: String) =
      McpOAuthPages.error(status, text).putHeaders(Connection.close)
    if BoundedBody.asksChunked(req) then
      IO.pure(unread(Status.LengthRequired, McpOAuthPages.NeedsLengthText))
    else if !req.contentType.exists(_.mediaType == MediaType.application.`x-www-form-urlencoded`)
    then IO.pure(unread(Status.BadRequest, McpOAuthPages.NotFormText))
    else
      BoundedBody.read(req, limits.maxPublicBodyBytes, limits.bodyTimeoutSec.seconds).flatMap {
        case BoundedBody.Outcome.Read(bytes) =>
          OAuthForm.parse(bytes) match
            case Right(form) => serve(form)
            case Left(_)     =>
              IO.pure(McpOAuthPages.error(Status.BadRequest, McpOAuthPages.NotFormText))
        case BoundedBody.Outcome.TooLarge =>
          IO.pure(unread(Status.PayloadTooLarge, McpOAuthPages.TooLargeText))
        case BoundedBody.Outcome.TimedOut =>
          IO.pure(unread(Status.RequestTimeout, McpOAuthPages.TimedOutText))
        case BoundedBody.Outcome.TooDeep =>
          IO.pure(McpOAuthPages.error(Status.BadRequest, McpOAuthPages.NotFormText))
      }

  private def guarded(step: String)(serve: => IO[Response[IO]]): IO[Response[IO]] =
    IO.defer(serve)
      .handleErrorWith(e =>
        logFailure(step, e)
          .as(McpOAuthPages.error(Status.ServiceUnavailable, McpOAuthPages.UnavailableText))
      )

  private def logFailure(step: String, e: Throwable): IO[Unit] =
    val state = e match
      case s: SQLException => Option(s.getSQLState).fold("")(st => s" (SQL state $st)")
      case _               => ""
    IO(logger.error(s"mcp oauth: the $step step failed: ${e.getClass.getName}$state"))

object McpOAuthAuthorizeRoutes:

  /** Whether a POST to one of the sign-in's forms came from another origin than `issuer`, from its
    * `Sec-Fetch-Site` and `Origin` values: refused when a `Sec-Fetch-Site` is present and is not
    * `same-origin`; with none, when an `Origin` is present, is not `null` and is not the issuer's
    * origin (scheme and authority compared ASCII case-insensitively, the port as written). A
    * request with neither passes. The pages send `Referrer-Policy: no-referrer`, so a browser sends
    * `Origin: null` on their own POSTs and `null` cannot be refused: `Sec-Fetch-Site` carries the
    * check in a browser that sends it.
    */
  def foreignPost(secFetchSite: List[String], origin: List[String], issuer: String): Boolean =
    if secFetchSite.nonEmpty then secFetchSite.exists(_ != "same-origin")
    else
      val own = originOf(issuer, header = false)
      origin.exists(o => o != "null" && (own.isEmpty || originOf(o, header = true) != own))

  /** `u`'s scheme and authority, ASCII-lowercased; for an `Origin` header value, None when it holds
    * more than an origin (user info, a path, a query or a fragment).
    */
  private def originOf(u: String, header: Boolean): Option[(String, String)] =
    scala.util
      .Try(new java.net.URI(u))
      .toOption
      .filter(x => x.getScheme != null && x.getRawAuthority != null && x.getRawUserInfo == null)
      .filter(x =>
        !header ||
          (Option(x.getRawPath).forall(_.isEmpty) && x.getRawQuery == null &&
            x.getRawFragment == null)
      )
      .map(x => (asciiLower(x.getScheme), asciiLower(x.getRawAuthority)))

  private def asciiLower(s: String): String =
    s.map(c => if c >= 'A' && c <= 'Z' then (c + ('a' - 'A')).toChar else c)
