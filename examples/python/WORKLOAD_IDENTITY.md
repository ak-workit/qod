# Workload identity for Flight SQL

A workload running under a cloud identity (today an AWS IAM role: EKS pod identity or IRSA, an EC2
instance profile, ECS or Lambda task roles, IAM Identity Center) can open a Flight SQL session with
the temporary credentials it already holds, so no QoD password is stored anywhere. The client
signs a short-lived proof of who it is; the manager has the cloud verify it, finds the tenant user
that identity is mapped to, and opens an ordinary session as that user: the user's roles, pool
grants and policies apply, and the sign-in's audit row names both the user and the cloud identity.

ADBC is the supported client. Azure, Google Cloud and Kubernetes service accounts come in later
releases.

## Configure the manager

Workload identity is on by default (`QOD_WORKLOAD_IDENTITY_ENABLED=false` turns sign-in off; tenant
admins can still manage issuers and mappings). It needs:

- **Flight SQL over TLS** (the default) with a certificate the clients trust. A proof is refused on
  a plain-text edge.
- **An audience unique to this deployment**, usually the Flight SQL host name clients connect to:
  `QOD_WORKLOAD_AUDIENCE=warehouse.example.com`, the same on every replica. A proof is signed for
  one audience, so a proof made for another service is useless here. An issuer can carry its own
  audience instead. While the deployment sets none, creating or updating an issuer without one is
  refused (`audience_required`); an issuer left with neither (the deployment's audience removed
  later, or a manifest import) refuses every sign-in, and the manager logs one WARN for it.
- **Outbound HTTPS from every manager replica to STS** in the regions the tenants trust
  (`https://sts.<region>.amazonaws.com/`, `amazonaws.com.cn` in China, `amazonaws.eu` in the
  European Sovereign Cloud).

`QOD_WORKLOAD_AWS_REGIONS` (comma-separated) pre-fills the regions of a new issuer in the console,
and `quack-flightsql.workloadIdentity.presets` (a list of `{ name, kind, config { regions = [...] },
audience }` in a configuration file) offers ready-made issuers there; neither registers anything.
The manager refuses to start when `QOD_WORKLOAD_AUDIENCE`, `QOD_WORKLOAD_AWS_REGIONS` or a preset
is not one an issuer could take.

Workload sign-in does not count as a Flight SQL authenticator: the manager still needs a password
backend or a bearer provider to boot.

## Trust a partition's regions and map roles (tenant admins)

An **issuer** is what a tenant trusts: for AWS, the regions whose STS may vouch for a caller, 1 to
32 regions of one partition (`aws`, `aws-cn`, `aws-us-gov` or `aws-eusc`). It names no account: a
mapping's role ARN pins the account. A tenant holds at most one issuer per partition. A **mapping**
pairs a role with a user of the tenant.

```sh
qod tenant workload issuer add acme corp-aws --kind aws --region us-east-1 --region eu-west-3
qod tenant workload mapping add acme corp-aws arn:aws:iam::123456789012:role/Loader --user loader
```

The console does the same under Tenant > Workload identities, and checks a proof there too. Change
an issuer's regions or audience with `qod tenant workload issuer update` (its regions stay in its
partition); removing an issuer removes its mappings.

A mapping names a role ARN (`arn:aws:iam::<account>:role/<name>`; an IAM path in it is dropped), or
the assumed-role ARN that `aws sts get-caller-identity` prints on the workload. For an IAM Identity
Center permission set, that is its `AWSReservedSSO_<set>_<suffix>` role, suffix included. The role
must be in the issuer's partition, and its name is stored lowercased, as IAM role names are unique
ignoring case. Every session of the role signs in as that one user: map separate roles when access
or audit must differ. Only roles sign in: an IAM user or the account root is refused.

Removing a mapping or its issuer, revoking the user's grants or disabling the user takes effect at
the session's next statement.

## Connect from a client

```sh
pip install 'qod[aws]'
AWS_PROFILE=engineering QOD_HOST=warehouse.example.com \
  qod sql --workload aws --tenant acme --pool analytics 'SELECT 1'
```

The client takes the credentials from the AWS SDK's chain and the region from
`QOD_WORKLOAD_AWS_REGION`, else `AWS_REGION`, else the region the AWS SDK resolves
(`AWS_DEFAULT_REGION` or the AWS profile); the region must be one the issuer lists. The audience
is `QOD_WORKLOAD_AUDIENCE`, else the Flight SQL host. It needs TLS and always verifies the edge
certificate; set `QOD_TLS_CA_FILE` for a private CA. A profile in `~/.qod/config.toml` keeps it
all:

```toml
[profiles.warehouse]
workload = "aws"
edge_host = "warehouse.example.com"
tenant = "acme"
pool = "analytics"
```

```sh
qod --profile warehouse sql 'SELECT 1'
uv run --project cli --extra aws examples/python/workload_client.py --profile warehouse
```

`workload_audience` and `workload_aws_region` set the audience and the region in a profile. To sign
in with a password on a profile that names a workload, pass `--workload ""` or set `QOD_WORKLOAD=`
(empty).

From your own Python code, without the profile:

```python
import adbc_driver_flightsql.dbapi as flight_sql
from adbc_driver_flightsql import DatabaseOptions
from qod_cli.workload import authorization

header = DatabaseOptions.RPC_CALL_HEADER_PREFIX.value
conn = flight_sql.connect(
    uri="grpc+tls://warehouse.example.com:31338",
    db_kwargs={
        DatabaseOptions.AUTHORIZATION_HEADER.value: authorization("aws", audience="warehouse.example.com"),
        header + "tenant": "acme",
        header + "pool": "analytics",
    },
    autocommit=True,
)
```

A proof is checked once, when the connection opens; the manager answers with a session bearer, which
the driver sends on every later call, and the session then runs until the edge's session lifetime
ends (`QOD_SESSION_TTL_SEC`, default 3600 s after the sign-in; see Security for what ends it sooner).
Opening another connection signs a fresh proof.

## When a sign-in is refused

Every proof refused for what it holds or whom it names gets the same answer, `UNAUTHENTICATED`
with `invalid, expired or unmapped workload identity proof`, so that a caller learns nothing about
the tenant's issuers and mappings; the manager logs the reason at DEBUG. A tenant admin sees the
exact reason with:

```sh
qod tenant workload check acme --workload aws        # signs here with the local AWS credentials
qod tenant workload check acme < proof.txt            # or reads a proof piped on stdin
```

which answers with the issuer, the role, the mapping and the user the proof resolves to, or the
reason it fails (an expired proof, a region the issuer does not list, no audience, a proof STS
refuses (one signed for another audience), a role no mapping names, a disabled user, ...). The check
opens no session and does not look at the pool. It sends the proof to the manager's REST API, so the
CLI sends it only to an `https://` manager URL or a plain `http://` one on the same host
(`localhost`, 127.0.0.0/8, `::1`), and refuses any other before it signs or reads a proof; the
console's Tenant > Workload identities checks a pasted proof only when the console itself is open
over HTTPS or on that host.

The other answers:

- A request the sign-in cannot take says what is wrong, as `UNAUTHENTICATED`: an edge without TLS,
  the `superuser` header, no `tenant` or `pool` header, sign-in turned off, or (once the proof
  signed in) a pool the tenant does not have.
- `UNAVAILABLE`, `the workload identity proof could not be verified right now; retry`: STS could not
  be reached, answered with a server error or throttled the manager, or the manager already has as
  many STS calls in flight as it allows. Retry with a fresh proof.
- `UNAUTHORIZED`, `permission denied: ...`: the proof signed in, but the mapped user may not use the
  pool (a disabled user, or no grant on the pool), as for any tenant user.

## Security

- A proof is a bearer credential for its window: up to 60 s after its signing time, which may be up
  to 5 minutes ahead of the manager's clock. Whoever holds it within that window opens sessions as
  the mapped user. It travels only over TLS (the check above also takes the loopback interface);
  never log it. Turning on botocore's DEBUG logging (the `botocore.auth` logger) in a program that
  signs proofs logs the canonical request and the signature, from which a proof can be rebuilt for
  its window.
- A workload session, opened from one proof, runs until the edge's session lifetime ends:
  `QOD_SESSION_TTL_SEC` (`quack-flightsql.sessionTtlSec`, default 3600 s) after its sign-in.
  Revoking the role's sessions in AWS (an `aws:TokenIssueTime` deny, deleting the role, changing its
  trust policy) ends no open QoD session: removing the mapping or the issuer, disabling the user or
  revoking its grants does, at the session's next statement.
- The manager checks a proof's shape, date and region before it calls STS, but not its signature,
  which only STS can check. So a forged but well-formed AWS proof naming a tenant with a matching
  issuer makes the manager call STS, and a flood of them (at most 32 STS calls in flight, 16 to one
  regional STS host) can slow genuine AWS sign-ins, or get them throttled and answered
  `UNAVAILABLE`, while it lasts; a tenant admin's dry run (`check`, console or CLI) uses the same
  STS exchange pool as sign-in.
- An anonymous caller needs no AWS credentials to tell, with a forged but well-formed proof, from
  the answer's time or from an `UNAVAILABLE` while STS is down, whether a tenant has an AWS issuer
  that accepts the proof's region and has an audience: the manager calls STS only once those checks
  pass.
- A workload session never runs the manager's SQL admin statements (`CREATE USER`, `GRANT`, ...):
  they go to the node as ordinary SQL, as on a personal access token's session.
- The native Quack front door (port 9494) does not take workload proofs.

## Wire format

For a client in another language (the ADBC Flight SQL driver of Go and R takes the same options):

1. Presign an HTTPS `GET` to `https://sts.<region>.<partition domain>/` with
   `Action=GetCallerIdentity&Version=2011-06-15`: SigV4 query signing (`AWS4-HMAC-SHA256`), service
   `sts`, the region, `X-Amz-Expires` from 1 to 60, the session token (`X-Amz-Security-Token`) when
   the credentials carry one, and the SHA-256 of the empty body as the payload hash, as botocore
   presigns it. Sign exactly the `host` header and `x-qod-workload-audience: <audience>`. The query
   holds `Action`, `Version` and the parameters SigV4 adds (`X-Amz-Algorithm`, `X-Amz-Credential`,
   `X-Amz-Date`, `X-Amz-Expires`, `X-Amz-SignedHeaders`, `X-Amz-Signature`, and
   `X-Amz-Security-Token` when present), each once, and nothing else. A proof is good until
   `X-Amz-Expires` seconds after its `X-Amz-Date`, which may be up to 5 minutes ahead of the
   manager's clock.
2. Encode the query string (without `?`) as unpadded base64url and send
   `authorization: Bearer qod_wi_v1_aws_<encoded query>` (ADBC database option
   `adbc.flight.sql.authorization_header`; at most 12288 characters from `qod_wi_v1_` on), with the
   call headers `tenant` and `pool` (`adbc.flight.sql.rpc.call_header.tenant`, `...pool`), over TLS.
   A proof is a credential for its window: never log it.
3. The manager answers with a Flight SQL session bearer, which the driver sends on every later call.

The partition domains are in the qod package's `aws-partitions.json`. Checked live against
`sts.us-east-1` in the `aws` partition: sign-in from a role assumed with an IAM user's keys and from
an EC2 instance profile; a session still running statements 90 s after its proof; a refusal at the
session's next statement once its mapping is removed; and the refusals of an account root, a proof
signed for another audience, a region the issuer does not list and an expired proof. An IAM Identity
Center session and the `aws-cn`, `aws-us-gov` and `aws-eusc` partitions have not been tried.
