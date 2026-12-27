package ai.starlake.quack.mcp

import ai.starlake.quack.ondemand.api.*
import ai.starlake.quack.ondemand.api.Dtos.given
import ai.starlake.quack.ondemand.auth.SessionScope
import ai.starlake.quack.ondemand.exports.{ExportJob, ExportStatus}
import cats.effect.IO
import io.circe.syntax.*
import io.circe.{Json, JsonObject}
import sttp.model.StatusCode

/** Query exports over MCP (issue 495, decision 24): start one, read it, list them, cancel one, and
  * list the tenant's destinations by name. No tool writes a destination: its keys would pass
  * through the chat. Every tool runs as the token's owner through the REST handlers, so MCP and
  * REST decide alike; `scopeOf` is MCP's view of a token (`CredentialScopes.mcpScopeOf`).
  */
final class McpExportTools(exports: ExportHandlers, scopeOf: SessionScope.Resolver):

  import McpExportTools.*
  import McpToolArgs.*

  def tools: List[McpToolDef] =
    List(exportQueryTool, getExportTool, listExportsTool, cancelExportTool, listDestinationsTool)

  private val exportQueryTool = McpToolDef(
    name = "export_query",
    description =
      "Run one SELECT as yourself and write its whole result, as one CSV or Parquet file, to one " +
        "of your tenant's export destinations (list_export_destinations), instead of returning " +
        "rows. Grants, masks and row policies apply as for run_sql, and so does the statement " +
        "time limit: an export past it fails. Answers at once with the running export and its " +
        "id: call get_export until its status is no longer running, and wait a few seconds " +
        "between two calls. Nothing is published when it fails or is cancelled. A user has at " +
        "most one running export. Errors to act on: export_running (you already have one: wait " +
        "for its end or cancel_export it), too_many_exports (the server runs as many as it may: " +
        "try again later), destination_not_found (take a name from list_export_destinations), " +
        "select_required (send one SELECT: no write, no batch, no COPY).",
    inputSchema = objectSchema(
      required = List("database", "sql", "destination"),
      props = "database" -> strProp("Database (tenant-db) to query."),
      "sql"         -> strProp("One SELECT, at most 100,000 characters."),
      "destination" -> strProp("Name of the destination."),
      "format"      -> strProp("csv (the default) or parquet."),
      "spreadsheet" -> boolProp(
        "CSV only, for a file a person opens in a spreadsheet: a text cell that would start a " +
          "formula gets a leading ' (default false)."
      ),
      "pool" -> strProp("Pool to run on; left out, one of the database's is picked.")
    ),
    adminOnly = false,
    run = (principal, args) =>
      startOf(args) match
        case Left(err)  => IO.pure(Left(err))
        case Right(req) =>
          exports.start(req, principal.rawToken).map(res => bridge(res).map(r => shown(r.job)))
  )

  private def startOf(args: JsonObject): Either[String, ExportStartRequest] =
    for
      database    <- required(args, "database")
      sql         <- required(args, "sql")
      destination <- required(args, "destination")
      format      <- optStr(args, "format")
      spreadsheet <- optBool(args, "spreadsheet")
      pool        <- optStr(args, "pool")
    yield ExportStartRequest(
      database = database,
      pool = pool,
      sql = sql,
      destination = destination,
      format = format.getOrElse("csv"),
      spreadsheet = spreadsheet.getOrElse(false)
    )

  private val getExportTool = McpToolDef(
    name = "get_export",
    description =
      "An export's state: running, succeeded, failed, cancelled or killed. Only a succeeded one " +
        "has a file at its location, with its rows and bytes; errorCode and error say why another " +
        "ended. While it is running, wait a few seconds between two calls. Your own succeeded " +
        "export carries a download link (link, good until linkExpiresAt) when its destination " +
        "gives them: anyone holding the link can download the file, so hand it only to the user. " +
        "With neither link nor linkError the destination gives no links or has changed: the file " +
        "is at location. linkError is the code of a link that could not be made just now: call " +
        "get_export again. A tenant admin reads the tenant's exports, without links. sql is the " +
        "start of the statement, sqlTruncated says there was more.",
    inputSchema = objectSchema(required = List("id"), props = "id" -> strProp("Export id.")),
    adminOnly = false,
    run = (principal, args) =>
      byId(args) { id =>
        exports.get(id, principal.rawToken)(scopeOf).flatMap {
          case Right(r) if r.job.status == ExportStatus.Succeeded.wire =>
            exports
              .link(id, principal.rawToken)(scopeOf)
              .map(link => Right(shown(r.job).deepMerge(linkFields(link))))
          case res => IO.pure(bridge(res).map(r => shown(r.job)))
        }
      }
  )

  private val listExportsTool = McpToolDef(
    name = "list_exports",
    description =
      "Your own exports, newest first. A tenant admin may name tenant to list every export of " +
        "that tenant. It carries no download link: get_export does. enabled says whether this " +
        "server runs exports.",
    inputSchema = objectSchema(
      required = Nil,
      props = "tenant" -> strProp("Id of a tenant you administer; left out, your own exports."),
      "limit" -> intProp("At most this many, up to 200 (default 50).")
    ),
    adminOnly = false,
    run = (principal, args) =>
      (for
        tenant <- optStr(args, "tenant")
        limit  <- optInt(args, "limit")
      yield ExportListRequest(tenant, limit.getOrElse(50))) match
        case Left(err)  => IO.pure(Left(err))
        case Right(req) =>
          exports.list(req, principal.rawToken)(scopeOf).map { res =>
            bridge(res).map(r =>
              Json.obj("enabled" -> r.enabled.asJson, "exports" -> r.exports.map(shown).asJson)
            )
          }
  )

  private val cancelExportTool = McpToolDef(
    name = "cancel_export",
    description =
      "Cancel your own running export; nothing is published. Answers the export as it stands, " +
        "which may read running for a few seconds more: get_export says how it ended.",
    inputSchema = objectSchema(required = List("id"), props = "id" -> strProp("Export id.")),
    adminOnly = false,
    run = (principal, args) =>
      byId(args) { id =>
        exports
          .cancel(id, principal.rawToken)(scopeOf)
          .map(res => bridge(res).map(r => shown(r.job)))
      }
  )

  private val listDestinationsTool = McpToolDef(
    name = "list_export_destinations",
    description =
      "The export destinations of your tenant: each one's name (what export_query takes), its " +
        "folder, its size limit in bytes when it has one, and how many seconds its download " +
        "links last (linkSeconds, 0: no links). A tenant admin sets them up in the console or " +
        "with the qod CLI, never here.",
    inputSchema = objectSchema(required = Nil),
    adminOnly = false,
    run = (principal, _) =>
      exports
        .destinations(ExportDestinationsRequest(), principal.rawToken)
        .map(res => bridge(res).map(_.asJson))
  )

  private def byId(args: JsonObject)(
      run: ExportIdRequest => IO[Either[String, Json]]
  ): IO[Either[String, Json]] =
    required(args, "id").fold(err => IO.pure(Left(err)), id => run(ExportIdRequest(id)))

object McpExportTools:

  /** A job as every tool answers it: with the start of its statement alone, whatever the handler
    * answered. An agent polls `get_export`, a statement holds up to 100,000 characters, and each
    * answer goes whole into the chat.
    */
  private def shown(job: ExportJobDto): Json =
    ExportJob.cutSql(job.sql).fold(job)(s => job.copy(sql = s, sqlTruncated = true)).asJson

  /** The refusals of a link that say this export has none for this caller: its destination gives no
    * links, it was removed or moved, or the caller is an admin who reads another user's export.
    */
  private val NoLink = Set("links_off", "destination_changed", "owner_only")

  /** What a succeeded export's answer says of its link: the link, nothing when it has none, or the
    * code of any other refusal, which must not read as "no link".
    */
  private def linkFields(link: Either[(StatusCode, ErrorResponse), ExportLinkResponse]): Json =
    link match
      case Right(l) => Json.obj("link" -> l.url.asJson, "linkExpiresAt" -> l.expiresAt.asJson)
      case Left((_, e)) if NoLink(e.error) => Json.obj()
      case Left((_, e))                    => Json.obj("linkError" -> e.error.asJson)
