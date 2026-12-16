package ai.starlake.quack.ondemand.api

import Dtos.given
import Endpoints.authToken
import sttp.tapir._
import sttp.tapir.generic.auto._
import sttp.tapir.json.circe._

/** Workload identity issuers and mappings of a tenant (examples/python/WORKLOAD_IDENTITY.md):
  * superusers and the tenant's admins. No MCP tool (McpCoverageSpec exclusion). Registered in
  * [[EndpointModules.all]].
  */
object WorkloadIdentityEndpoints:

  private val base = endpoint
    .in("api" / "tenant" / "workload")
    .errorOut(statusCode.and(jsonBody[ErrorResponse]))

  private type Out[Req, Resp] =
    PublicEndpoint[(Req, Option[String]), (sttp.model.StatusCode, ErrorResponse), Resp, Any]

  val listIssuers: Out[WorkloadIssuerListRequest, WorkloadIssuerListResponse] =
    base.post
      .in("issuer" / "list")
      .in(jsonBody[WorkloadIssuerListRequest])
      .in(authToken)
      .out(jsonBody[WorkloadIssuerListResponse])

  val createIssuer: Out[WorkloadIssuerCreateRequest, WorkloadIssuerResponse] =
    base.post
      .in("issuer" / "create")
      .in(jsonBody[WorkloadIssuerCreateRequest])
      .in(authToken)
      .out(jsonBody[WorkloadIssuerResponse])

  val updateIssuer: Out[WorkloadIssuerUpdateRequest, WorkloadIssuerResponse] =
    base.post
      .in("issuer" / "update")
      .in(jsonBody[WorkloadIssuerUpdateRequest])
      .in(authToken)
      .out(jsonBody[WorkloadIssuerResponse])

  val deleteIssuer: Out[WorkloadIssuerDeleteRequest, WorkloadIssuerResponse] =
    base.post
      .in("issuer" / "delete")
      .in(jsonBody[WorkloadIssuerDeleteRequest])
      .in(authToken)
      .out(jsonBody[WorkloadIssuerResponse])

  val listMappings: Out[WorkloadMappingListRequest, WorkloadMappingListResponse] =
    base.post
      .in("mapping" / "list")
      .in(jsonBody[WorkloadMappingListRequest])
      .in(authToken)
      .out(jsonBody[WorkloadMappingListResponse])

  val createMapping: Out[WorkloadMappingCreateRequest, WorkloadMappingResponse] =
    base.post
      .in("mapping" / "create")
      .in(jsonBody[WorkloadMappingCreateRequest])
      .in(authToken)
      .out(jsonBody[WorkloadMappingResponse])

  val deleteMapping: Out[WorkloadMappingDeleteRequest, WorkloadMappingResponse] =
    base.post
      .in("mapping" / "delete")
      .in(jsonBody[WorkloadMappingDeleteRequest])
      .in(authToken)
      .out(jsonBody[WorkloadMappingResponse])

  val check: Out[WorkloadCheckRequest, WorkloadCheckResponse] =
    base.post
      .in("check")
      .in(jsonBody[WorkloadCheckRequest])
      .in(authToken)
      .out(jsonBody[WorkloadCheckResponse])
