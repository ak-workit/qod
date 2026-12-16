"""Workload identity proofs for the Flight SQL edge (examples/python/WORKLOAD_IDENTITY.md).

A proof is the value of ADBC's authorization option: `Bearer qod_wi_v1_<kind>_<token>`. The
provider SDKs are optional extras, imported only for their kind (`pip install 'qod[aws]'` or
`'qod[azure]'`).

A proof holds the caller's session token and a signature: anyone holding it signs in as that
workload until it expires. Nothing here prints, logs or quotes one, and no error names a key.
"""

from __future__ import annotations

import base64
import ipaddress
import os
from urllib.parse import urlsplit

from .aws_partitions import for_region

PREFIX = "qod_wi_v1_"
AUDIENCE_HEADER = "x-qod-workload-audience"
EXPIRES_SEC = 60
MAX_JWT_PROOF_CHARS = 16384  # the server's JwtWorkloadVerifier.MaxProofChars, prefix included


def may_carry_proofs(url: str) -> bool:
    """Whether a proof may be sent to `url`: over HTTPS, or over plain HTTP to this host only
    (`localhost`, 127.0.0.0/8, ::1), whose traffic never reaches a network. The console's
    `mayCarryProofs` (ui/src/api/workloadIdentity.ts) applies the same rule."""
    try:
        parts = urlsplit(url.strip())
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
    except ValueError:
        return False
    if scheme == "https":
        return host != ""
    if scheme != "http":
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def audience_for(kind: str, configured: str, edge_host: str) -> str:
    """The audience a proof of `kind` names: the configured one, else for AWS the Flight SQL host.
    An Azure token names the app registration the issuer trusts, which no host can stand for."""
    if configured:
        return configured
    if kind == "azure":
        raise ValueError(
            "an azure proof names its audience, the App ID URI (api://...) or client id of the app "
            "registration the issuer trusts: set QOD_WORKLOAD_AUDIENCE or the profile's "
            "workload_audience"
        )
    return edge_host


def authorization(
    kind: str, *, audience: str, aws_region: str = "", session=None, credential=None
) -> str:
    """The `Bearer ...` value proving this process's cloud identity to the edge `audience`."""
    signer = _SIGNERS.get(kind)
    if signer is None:
        raise ValueError(f"unsupported workload kind {kind!r}; supported: {', '.join(KINDS)}")
    if not audience:
        raise ValueError("a workload proof needs an audience: set QOD_WORKLOAD_AUDIENCE")
    return "Bearer " + signer(
        audience=audience, aws_region=aws_region, session=session, credential=credential
    )


def aws_proof(*, audience: str, region: str = "", session=None) -> str:
    """A presigned STS GetCallerIdentity query, valid 60 s, signing the audience header.

    The region comes from the argument, else AWS_REGION, else the AWS profile; the STS host from
    the region's partition (the table the server reads). botocore signs a presigned query over the
    SHA-256 of the empty body, as the server recomputes it.
    """
    try:
        import boto3
        from botocore.auth import SigV4QueryAuth
        from botocore.awsrequest import AWSRequest
    except ImportError as exc:
        raise RuntimeError("install the AWS extra: pip install 'qod[aws]'") from exc
    session = session or boto3.Session()
    region = region or os.getenv("AWS_REGION") or session.region_name or ""
    if not region:
        raise ValueError(
            "set an AWS region: QOD_WORKLOAD_AWS_REGION, AWS_REGION or the AWS profile's region"
        )
    partition = for_region(region)
    if partition is None:
        raise ValueError(f"no AWS partition serves region {region!r}")
    credentials = session.get_credentials()
    if credentials is None:
        raise RuntimeError("the AWS SDK found no credentials")
    request = AWSRequest(
        method="GET",
        url=partition.sts_endpoint(region) + "?Action=GetCallerIdentity&Version=2011-06-15",
        headers={AUDIENCE_HEADER: audience},
    )
    SigV4QueryAuth(
        credentials.get_frozen_credentials(), "sts", region, expires=EXPIRES_SEC
    ).add_auth(request)
    query = urlsplit(request.url).query.encode("ascii")
    return PREFIX + "aws_" + base64.urlsafe_b64encode(query).rstrip(b"=").decode("ascii")


def azure_proof(*, audience: str, credential=None) -> str:
    """A Microsoft Entra access token for `<audience>/.default`, from whatever
    DefaultAzureCredential finds (a managed identity, workload identity, the environment, the
    Azure CLI). The token's audience is the app registration's client id (v2 tokens) or the App
    ID URI asked for (v1 tokens): the issuer's audience on the manager must be that value."""
    scope = f"{audience}/.default"
    if credential is not None:
        return _jwt_proof(credential.get_token(scope).token)
    try:
        from azure.identity import DefaultAzureCredential
    except ImportError as exc:
        raise RuntimeError("install the Azure extra: pip install 'qod[azure]'") from exc
    with DefaultAzureCredential() as owned:
        return _jwt_proof(owned.get_token(scope).token)


def _jwt_proof(token: str) -> str:
    proof = PREFIX + "jwt_" + token
    if len(proof) > MAX_JWT_PROOF_CHARS:
        raise ValueError(
            f"the proof would be longer than the {MAX_JWT_PROOF_CHARS} characters it may hold "
            "(the token with its prefix)"
        )
    return proof


def _aws(*, audience, aws_region, session, credential):
    return aws_proof(audience=audience, region=aws_region, session=session)


def _azure(*, audience, aws_region, session, credential):
    return azure_proof(audience=audience, credential=credential)


_SIGNERS = {"aws": _aws, "azure": _azure}
KINDS = tuple(_SIGNERS)
