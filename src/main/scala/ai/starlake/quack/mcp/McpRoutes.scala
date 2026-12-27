package ai.starlake.quack.mcp

import ai.starlake.quack.{McpConfig, RestLimitsConfig}
import ai.starlake.quack.edge.BoundedBody
import ai.starlake.quack.mcp.oauth.{McpOAuthDiscovery, McpOAuthSettings, McpResource, OAuthTokens}
import ai.starlake.quack.ondemand.auth.{PatPrincipal, TokenRestriction}
import cats.effect.IO
import com.typesafe.scalalogging.LazyLogging
import io.circe.{Json, JsonObject}
import io.circe.parser.decode
import org.http4s.{HttpRoutes, MediaType, Response, Status}
import org.http4s.dsl.io._
import org.http4s.headers.`Content-Type`
import org.typelevel.ci.CIString

import java.nio.charset.StandardCharsets.UTF_8
import scala.concurrent.duration.*

/** One MCP tool: metadata for `tools/list` plus its executable body. `run`'s `Left(message)`
  * becomes a `tools/call` result with `isError: true` (a normal result the agent acts on, per the
  * MCP error-layering contract), never a JSON-RPC error.
  */
final case class McpToolDef(
    name: String,
    description: String,
    inputSchema: Json,
    adminOnly: Boolean,
    run: (McpPrincipal, JsonObject) => IO[Either[String, Json]]
)

/** The MCP Streamable HTTP endpoint: `POST /mcp` and `POST /mcp/t/<tenant id>` (a token of that
  * tenant only), one JSON-RPC message per request, plain JSON response, no SSE and no session id,
  * so any HA replica answers any request.
  *
  * Auth first, before the body is even read: `Authorization: Bearer <t>` where `t` is a live
  * personal access token or, while OAuth is on, an OAuth access token whose grant names the MCP URL
  * the request came to (issue #496), and nothing else. A session JWT fails by construction (no
  * `qod_pat_` or `qod_oat_` prefix, so both lookups refuse it), which is the design: `/mcp` never
  * admits session credentials and never runs unauthenticated. A token costs database lookups, so it
  * resolves on `IO.blocking`, off the compute threads.
  *
  * Only a caller whose token was admitted gets its body read, and the read is bounded
  * (`BoundedBody`, the REST guard's own): past `limits.maxBodyBytes` is `413`, not whole within
  * `limits.bodyTimeoutSec` is `408` (both say `Connection: close`, as the rest of the body stays
  * unread, and so does the `401` of a token that was not admitted), and JSON nested too deep is a
  * JSON-RPC parse error (see `BoundedBody.MaxNesting`). The bytes are read as UTF-8. `limits` has
  * no default, so a wiring cannot forget it.
  *
  * `credentials` is the narrow seam (`McpCredentials.live` over `PatAuthenticator` and, while OAuth
  * is on, `McpOAuthAuthenticator` in Main) so protocol tests need no store. What it resolves passes
  * [[McpRoutes.admitsPat]] and [[McpRoutes.admitsOn]] too, so a staff token, any tenant-less one
  * whose owner is no superuser, and a token of another tenant on a tenant URL are a 401 whatever
  * the wiring. A PAT that passes them is admitted only when `patUsed` records its use, so one
  * revoked or expired since it was read is the same 401.
  */
final class McpRoutes(
    cfg: McpConfig,
    credentials: McpCredentials,
    tools: List[McpToolDef],
    serverVersion: String,
    limits: RestLimitsConfig,
    /** A tool's error REST would answer 5xx or 409, as a caller who is not a superuser reads it
      * (`TenantDb.textShownToTenant`). A refusal of the request stays as it is.
      */
    textForTenant: String => String,
    /** Every tool answer as a caller who is not a superuser reads it, as to the managed bucket. A
      * result gets `ManagedBucketMask.maskBody` (its error fields broadly, every other value
      * strictly: only the managed bucket with its own endpoint; `run_sql` rows and SQL text as they
      * are), an error `maskError`. What the call's own arguments wrote (a statement's literal its
      * error echoes) stays as written, so a correct guess reads like a wrong one. `/mcp` is mounted
      * outside the REST guard, whose answers get the same rewrite, so it is applied here.
      */
    managedBucketMask: ai.starlake.quack.ondemand.storage.ManagedBucketMask,
    /** OAuth sign-in on MCP (issue #496): while set, a 401 carries the `WWW-Authenticate` challenge
      * that points a chat client at the URL's protected resource document. No default, so every
      * wiring states whether OAuth is on.
      */
    oauth: Option[McpOAuthSettings]
) extends LazyLogging:

  import McpJsonRpc._

  // Thrown at boot (Main builds this once): a tool named after a reserved tools-axis entry, such
  // as the REST data edge's `rest`, would let one PAT allowlist entry admit two different surfaces.
  tools.map(_.name).filter(TokenRestriction.ReservedToolNames.contains) match
    case Nil      => ()
    case reserved =>
      throw new IllegalArgumentException(
        s"MCP tool name(s) ${reserved.mkString(", ")} are reserved on the PAT tools axis"
      )

  private val byName: Map[String, McpToolDef] = tools.map(t => t.name -> t).toMap

  private def authenticate(header: Option[String], resource: McpResource): Option[McpPrincipal] =
    McpRoutes.bearerOf(header).flatMap { token =>
      if token.startsWith(OAuthTokens.AccessPrefix) then
        // An OAuth access token, only while OAuth is on and only on the MCP URL its grant names
        // (issue #496); the store checks the URL and records the use in one statement. A tenant
        // URL then admits only an owner of that tenant, as for a PAT, should a grant ever name
        // another tenant's URL than its owner's.
        oauth
          .flatMap(s => credentials.oauth(token, s.resourceOf(resource)))
          .filter(McpRoutes.admitsPat)
          .filter(McpRoutes.admitsOn(resource))
          .map(p => new McpPrincipal.Pat(p, token))
      else
        // A tenant-less PAT reaches MCP only when its owner is a superuser (issue #274), and a
        // tenant URL only a PAT of that tenant (issue #496); a refused request records no use.
        // The token is admitted only once its use is recorded on a still-live row: a revocation
        // or an expiry that lands after the read (or while the stamp waits on the revocation's
        // row lock) records nothing, and the request is refused as an unknown token is.
        credentials
          .pat(token)
          .filter(McpRoutes.admitsPat)
          .filter(McpRoutes.admitsOn(resource))
          .filter(p => credentials.patUsed(p.patId))
          .map(p => new McpPrincipal.Pat(p, token))
    }

  private def mayUse(principal: McpPrincipal, tool: McpToolDef): Boolean =
    (!tool.adminOnly || principal.isAdmin) &&
      principal.restriction.allowsTool(tool.name) &&
      (!principal.restriction.readOnly || McpRoutes.ReadOnlyTools(tool.name))

  private def jsonResponse(status: Status, body: Json): Response[IO] =
    Response[IO](status)
      .withEntity(body.noSpaces)
      .withContentType(`Content-Type`(MediaType.application.json))

  def routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
    case req @ POST -> Root / "mcp" => serve(req, McpResource.Bare)

    case req @ POST -> Root / "mcp" / "t" / _ =>
      McpResource.tenantIn(req.uri.path) match
        case Some(resource) => serve(req, resource)
        case None           => IO.pure(Response[IO](Status.NotFound))

    case GET -> Root / "mcp" =>
      IO.pure(Response[IO](Status.MethodNotAllowed))

    case req @ GET -> Root / "mcp" / "t" / _ =>
      IO.pure(
        Response[IO](
          if McpResource.tenantIn(req.uri.path).isDefined then Status.MethodNotAllowed
          else Status.NotFound
        )
      )
  }

  /** Auth first, before the body is read; then the bounded read and the dispatch. */
  private def serve(req: org.http4s.Request[IO], resource: McpResource): IO[Response[IO]] =
    val header = req.headers.get(CIString("Authorization")).map(_.head.value)
    // A token costs a database lookup, so it resolves off the compute threads.
    IO.blocking(authenticate(header, resource)).flatMap {
      case None =>
        IO.pure(unauthorized(resource, McpRoutes.bearerOf(header).exists(_.nonEmpty)))
      case Some(principal) => readAndDispatch(req, principal)
    }

  /** The refusal of a request no credential admits. `Connection: close`, as its body stays unread;
    * with OAuth on, the challenge naming the URL's protected resource document.
    */
  private def unauthorized(resource: McpResource, tokenPresented: Boolean): Response[IO] =
    val refused = jsonResponse(
      Status.Unauthorized,
      Json.obj("error" -> Json.fromString("unauthorized"))
    ).putHeaders(org.http4s.headers.Connection.close)
    oauth.fold(refused)(s =>
      refused.putHeaders(
        org.http4s.Header.Raw(
          CIString("WWW-Authenticate"),
          McpOAuthDiscovery.challenge(s, resource, tokenPresented)
        )
      )
    )

  private def readAndDispatch(
      req: org.http4s.Request[IO],
      principal: McpPrincipal
  ): IO[Response[IO]] =
    BoundedBody.read(req, limits.maxBodyBytes, limits.bodyTimeoutSec.seconds).flatMap {
      case BoundedBody.Outcome.Read(bytes) =>
        decode[Request](new String(bytes, UTF_8)) match
          case Left(_) =>
            IO.pure(jsonResponse(Status.Ok, err(None, ParseError, "malformed JSON-RPC request")))
          case Right(rpc) => dispatch(principal, rpc)
      case BoundedBody.Outcome.TooDeep =>
        IO.pure(jsonResponse(Status.Ok, err(None, ParseError, "request nests too deeply")))
      case BoundedBody.Outcome.TooLarge =>
        IO.pure(
          jsonResponse(
            Status.PayloadTooLarge,
            Json.obj("error" -> Json.fromString("payload_too_large"))
          ).putHeaders(org.http4s.headers.Connection.close)
        )
      case BoundedBody.Outcome.TimedOut =>
        IO.pure(
          jsonResponse(
            Status.RequestTimeout,
            Json.obj("error" -> Json.fromString("request_timeout"))
          ).putHeaders(org.http4s.headers.Connection.close)
        )
    }

  private def dispatch(principal: McpPrincipal, rpc: Request): IO[Response[IO]] =
    rpc.method match
      case "initialize" =>
        IO.pure(
          jsonResponse(
            Status.Ok,
            ok(
              rpc.id,
              Json.obj(
                "protocolVersion" -> Json.fromString("2025-06-18"),
                "capabilities"    -> Json.obj("tools" -> Json.obj()),
                "serverInfo"      -> Json.obj(
                  "name"    -> Json.fromString("quack-on-demand"),
                  "version" -> Json.fromString(serverVersion)
                )
              )
            )
          )
        )

      case "notifications/initialized" =>
        IO.pure(Response[IO](Status.Accepted))

      case "ping" =>
        IO.pure(jsonResponse(Status.Ok, ok(rpc.id, Json.obj())))

      case "tools/list" =>
        val visible = tools.filter(t => mayUse(principal, t))
        val listed  = visible.map { t =>
          Json.obj(
            "name"        -> Json.fromString(t.name),
            "description" -> Json.fromString(t.description),
            "inputSchema" -> t.inputSchema
          )
        }
        IO.pure(jsonResponse(Status.Ok, ok(rpc.id, Json.obj("tools" -> Json.arr(listed*)))))

      case "tools/call" =>
        val params = rpc.params.getOrElse(JsonObject.empty)
        val name   = params("name").flatMap(_.asString).getOrElse("")
        val args   = params("arguments").flatMap(_.asObject).getOrElse(JsonObject.empty)
        // What the caller wrote: every string of its arguments.
        val said = McpRoutes.stringsOf(Json.fromJsonObject(args)).mkString("\n")
        byName.get(name) match
          // adminOnly AND the token allowlist are re-checked HERE, not just at listing
          // time: the server never trusts that a client only calls the tools it was
          // shown. Unauthorized and unknown collapse to one answer (no tier-probing
          // oracle) -- a tool outside the allowlist falls into the same `case _` as a
          // name that does not exist at all.
          case Some(tool) if mayUse(principal, tool) =>
            tool
              .run(principal, args)
              .map {
                case Right(json) =>
                  val text = json.noSpaces
                  val read =
                    if principal.superuser then text
                    else managedBucketMask.maskBody(text, error = false, said = said)
                  toolResult(rpc.id, read, isError = false)
                case Left(error) =>
                  val (msg, serverFailure) = McpToolArgs.readToolError(error)
                  val read                 =
                    if serverFailure && !principal.superuser then textForTenant(msg) else msg
                  if read != msg then logger.error(s"mcp tools/call $name: $msg")
                  val shown =
                    if principal.superuser then read else managedBucketMask.maskError(read, said)
                  toolResult(rpc.id, shown, isError = true)
              }
              .handleError { t =>
                val correlationId = java.util.UUID.randomUUID().toString.take(8)
                logger.error(s"mcp tools/call $name failed [$correlationId]", t)
                jsonResponse(
                  Status.Ok,
                  err(rpc.id, InternalError, s"internal error (correlation id $correlationId)")
                )
              }
          case _ =>
            IO.pure(jsonResponse(Status.Ok, err(rpc.id, InvalidParams, s"unknown tool: '$name'")))

      case other =>
        IO.pure(jsonResponse(Status.Ok, err(rpc.id, MethodNotFound, s"method not found: '$other'")))

  private def toolResult(id: Option[Json], text: String, isError: Boolean): Response[IO] =
    jsonResponse(
      Status.Ok,
      ok(
        id,
        Json.obj(
          "content" -> Json.arr(
            Json.obj("type" -> Json.fromString("text"), "text" -> Json.fromString(text))
          ),
          "isError" -> Json.fromBoolean(isError)
        )
      )
    )

object McpRoutes:

  /** Every string `json` holds, its keys' included. */
  private[mcp] def stringsOf(json: Json): List[String] =
    json.fold(
      Nil,
      _ => Nil,
      _ => Nil,
      s => List(s),
      _.toList.flatMap(stringsOf),
      _.toList.flatMap((k, v) => k :: stringsOf(v))
    )

  /** Whether a resolved PAT may use `/mcp` (issue #274): a tenant's token, or a tenant-less one
    * only when its owner is a superuser. A staff token, and any other tenant-less owner, holds no
    * data plane and no MCP tool, so it is refused like a token that did not resolve.
    */
  def admitsPat(p: PatPrincipal): Boolean =
    p.user.tenant.isDefined || p.user.isSuperuser

  /** The token of an `Authorization: Bearer <token>` header; the empty string for `Bearer `. */
  def bearerOf(header: Option[String]): Option[String] =
    header.filter(_.startsWith("Bearer ")).map(_.stripPrefix("Bearer "))

  /** Whether a resolved PAT may use `resource`: bare `/mcp` any admitted PAT, a tenant URL only a
    * PAT whose owner belongs to that tenant (so never a superuser's, which has no tenant).
    */
  def admitsOn(resource: McpResource)(p: PatPrincipal): Boolean = resource match
    case McpResource.Bare       => true
    case McpResource.Tenant(id) => p.user.tenant.contains(id)

  /** The tools a token with a ceiling of `RO` may use. A tool not named here is closed to it, so a
    * new tool stays closed until someone decides it only reads. `run_sql` is here because the
    * ceiling already limits what the statement may do.
    */
  val ReadOnlyTools: Set[String] = Set(
    // Data
    "run_sql",
    "list_databases",
    "list_tables",
    "describe_table",
    "table_history",
    "list_snapshots",
    "my_usage",
    "list_recoverable",
    "list_my_s3_credentials",
    // Exports: one runs a SELECT as its owner, as run_sql does, and writes nothing in a database.
    "export_query",
    "get_export",
    "list_exports",
    "cancel_export",
    "list_export_destinations",
    // Branches
    "list_branches",
    "branch_changes",
    "diff",
    // Administration
    "list_pools",
    "get_pool_status",
    "active_statements",
    "maintenance_runs",
    "get_maintenance_policy",
    "audit_search",
    "list_databases_admin",
    "metastore_defaults",
    "list_pool_permissions",
    "list_tenants",
    "list_tenant_locations",
    "list_users",
    "user_effective_permissions",
    "list_groups",
    "list_roles",
    "list_group_role_memberships",
    "manifest_export",
    "list_pats",
    "get_config",
    "statement_history",
    "usage_trends",
    "usage_report"
  )
