# Workload identity for Flight SQL

A workload running under a cloud identity (an AWS IAM role: EKS pod identity or IRSA, an EC2
instance profile, ECS or Lambda task roles, IAM Identity Center; an Azure managed identity or
service principal: a VM, Container Apps, AKS workload identity; or a Google Cloud service account:
Cloud Run, Compute Engine, Cloud Functions, GKE workload identity with a bound service account) can
open a Flight SQL session with the credentials it already holds, so no QoD password is stored
anywhere. The client sends a proof of who it is, which expires (an AWS proof at most 60 s after it
is signed, an Azure access token after up to 24 hours, a Google ID token after one hour); the
manager has it verified (by AWS STS, or against the signing keys Microsoft Entra or Google
publishes), finds the tenant user that identity is mapped to, and opens an ordinary session as that
user: the user's roles, pool grants and policies apply, and the sign-in's audit row names both the
user and the cloud identity.

ADBC is the supported client. Kubernetes service accounts come in a later release.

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
  European Sovereign Cloud), to `https://login.microsoftonline.com/` for Azure issuers, and to
  `https://www.googleapis.com/` for Google Cloud issuers.

`QOD_WORKLOAD_AWS_REGIONS` (comma-separated) pre-fills the regions of a new issuer in the console,
and `quack-flightsql.workloadIdentity.presets` (a list of `{ name, kind, config, audience }` in a
configuration file, `config` being `{ regions = [...] }` for aws, `{ entraTenantId = "..." }` for
azure and `{}` for gcp) offers ready-made issuers there; neither registers anything.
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

## Trust an Entra tenant and map its identities (Azure)

An Azure workload signs in with a Microsoft Entra access token for an app registration of your
own, the resource whose audience the issuer names. Entra issues that token in the workload's own
directory (Entra tenant). Register the app once per directory whose workloads sign in, or once as
a multi-tenant app, which needs a service principal in each directory other than its own whose
workloads sign in (`az ad sp create --id <client id>` there), else their clients fail
(`AADSTS500011`) before QoD sees anything. A multi-tenant app is one registered for accounts in
any organizational directory (`az ad app create ... --sign-in-audience AzureADMultipleOrgs`, or the
portal's Supported account types), and its Application ID URI must use a verified domain of its
directory or be `api://<client id>`. Each issuer's `--audience` names the app as that directory's
tokens carry it, its App ID URI or its client id (step 2). To register it:

1. In Entra ID, register an application (no redirect URI) and give it an Application ID URI
   (Expose an API). `api://<client id>`, which the portal suggests, always works; a URI of your
   own, for example `api://warehouse.example.com`, must contain a verified domain of the
   directory, its tenant id or the app's client id under the directory's default policy. From the
   CLI: `az ad app create --display-name <name> --identifier-uris api://warehouse.example.com`,
   then `az ad sp create --id <client id>` (the portal creates that service principal itself; it
   holds the app's enterprise application settings). Keep the app without redirect URIs and with
   public client flows off: an ID token issued to the app would carry the same `iss`, `aud`, `tid`
   and `oid` as an access token for it.
2. Choose the token version, the manifest's `api.requestedAccessTokenVersion`: `2` puts the app's
   client id in the token's audience, whatever the workload asked for; `null` (the default) or `1`
   the App ID URI the workload asked for. The issuer's audience on QoD must be that value, and the
   workload asks for the same one: the App ID URI with v1 tokens, the client id with v2 tokens.
   Set it in the portal's manifest editor, or through Microsoft Graph, which names the app by its
   object id, not its client id:

   ```sh
   OBJECT_ID=$(az ad app show --id <client id> --query id -o tsv)
   az rest --method PATCH --uri "https://graph.microsoft.com/v1.0/applications/$OBJECT_ID" \
     --headers Content-Type=application/json --body '{"api":{"requestedAccessTokenVersion":2}}'
   ```

   After a change of version, a managed identity is still handed the token it holds for the
   resource it asks for, for up to 24 hours: ask by the value the new version expects (the client
   id for v2), or wait for that token to expire.

Then a tenant admin adds the issuer and maps each identity by its object id:

```sh
qod tenant workload issuer add acme corp-azure --kind azure \
  --entra-tenant-id <directory (tenant) id> --audience api://warehouse.example.com
qod tenant workload mapping add acme corp-azure <object id> --user loader
```

Give an azure issuer its own `--audience`: without one it takes the deployment's
(`QOD_WORKLOAD_AUDIENCE`, usually the Flight SQL host name), which an Entra token never carries
unless that value is the app's App ID URI or client id, so every sign-in through it would fail
(`wrong_audience`). A tenant holds at most one issuer per Entra tenant;
`qod tenant workload issuer update --audience` changes its audience, and its Entra tenant never
changes (remove the issuer and add another).

The subject is the identity's object (principal) id, a GUID, never an app registration's
application (client) id:

- a user-assigned managed identity:
  `az identity show --name <identity> --resource-group <group> --query principalId -o tsv`;
- a system-assigned one, the resource's identity, for example a VM's:
  `az vm identity show --name <vm> --resource-group <group> --query principalId -o tsv`;
- a service principal: `az ad sp show --id <app id> --query id -o tsv`.

QoD fetches the Entra tenant's signing keys from
`https://login.microsoftonline.com/<tenant id>/discovery/v2.0/keys` only, so the manager needs
egress to that host.

On the workload, `pip install 'qod[azure]'`, set `QOD_WORKLOAD_AUDIENCE` to the same audience (or
the profile's `workload_audience`: an Azure proof has no default audience), and run
`qod sql --workload azure ...` or pass `qod_cli.workload.authorization("azure", audience=...)` to
ADBC. The token comes from `DefaultAzureCredential`: a VM's or Container App's managed identity
(`AZURE_CLIENT_ID` picks one when a resource has several user-assigned identities), AKS workload
identity, the environment's service principal, or a developer's `az login`. For `az login`, the app
registration must pre-authorize the Azure CLI, client id `04b07795-8ddb-461a-bbee-02f9e1bf7b46`
(Expose an API, Authorized client applications, which needs a scope of the app's own), the
mapping names the developer's own object id (`az ad signed-in-user show --query id -o tsv`), and
the sign-in's audit row names that Azure CLI client id as the caller.

## Trust Google Cloud and map its service accounts

A Google Cloud workload signs in with an ID token Google signs for its service account, for the
audience the workload asks for. Google signs every service account's tokens with one key set, so
a gcp issuer names no project: it trusts Google, and the mappings say which service accounts sign
in. A tenant holds one gcp issuer.

```sh
qod tenant workload issuer add acme corp-gcp --kind gcp
qod tenant workload mapping add acme corp-gcp <unique id> --user loader
```

The issuer takes the deployment's audience (`QOD_WORKLOAD_AUDIENCE`, usually the Flight SQL host
name) unless `--audience` names another; the workload asks for the same value, which the qod
client does by default.

The subject is the service account's unique id, its digits, never its email: an email can name
another account once the first is deleted and a new one takes its name.

```sh
gcloud iam service-accounts describe loader@acme-prod.iam.gserviceaccount.com \
  --format='value(uniqueId)'
```

QoD fetches Google's signing keys from `https://www.googleapis.com/oauth2/v3/certs` only, so the
manager needs egress to that host.

On the workload, `pip install 'qod[gcp]'` and run `qod sql --workload gcp ...`, or pass
`qod_cli.workload.authorization("gcp", audience=...)` to ADBC. The token comes from google-auth's
`fetch_id_token`: the metadata server of Compute Engine, Cloud Run, Cloud Functions or GKE (GKE
workload identity needs the Kubernetes service account bound to a Google service account; a
Kubernetes service account used as a principal directly has no ID token there), or
`GOOGLE_APPLICATION_CREDENTIALS` naming a service account key file. A gcloud user login cannot
mint an ID token for another audience.

A developer signs in as a service account they may impersonate (the Service Account OpenID
Connect Identity Token Creator role, `roles/iam.serviceAccountOpenIdTokenCreator`, on it) with
`gcloud auth application-default login --impersonate-service-account <email>`, then sets
`GOOGLE_APPLICATION_CREDENTIALS` to the file it writes
(`~/.config/gcloud/application_default_credentials.json`, or
`%APPDATA%\gcloud\application_default_credentials.json` on Windows): `fetch_id_token` reads only
the file that variable names, never gcloud's default file on its own. The mapping names that
service account's unique id.

## Connect from a client

```sh
pip install 'qod[aws]'
AWS_PROFILE=engineering QOD_HOST=warehouse.example.com \
  qod sql --workload aws --tenant acme --pool analytics 'SELECT 1'
```

With `--workload aws` the client takes the credentials from the AWS SDK's chain and the region
from `QOD_WORKLOAD_AWS_REGION`, else `AWS_REGION`, else the region the AWS SDK resolves
(`AWS_DEFAULT_REGION` or the AWS profile); the region must be one the issuer lists. The audience
is `QOD_WORKLOAD_AUDIENCE`, else the Flight SQL host.

```sh
pip install 'qod[azure]'
QOD_WORKLOAD_AUDIENCE=api://warehouse.example.com QOD_HOST=warehouse.example.com \
  qod sql --workload azure --tenant acme --pool analytics 'SELECT 1'
```

With `--workload azure` the token comes from `DefaultAzureCredential`, and the audience must be set
(`QOD_WORKLOAD_AUDIENCE` or the profile's `workload_audience`): an Azure proof has no default
audience.

```sh
pip install 'qod[gcp]'
QOD_HOST=warehouse.example.com qod sql --workload gcp --tenant acme --pool analytics 'SELECT 1'
```

With `--workload gcp` the audience is `QOD_WORKLOAD_AUDIENCE`, else the Flight SQL host, as for
AWS. Every kind needs TLS and always verifies the edge certificate; set `QOD_TLS_CA_FILE` for
a private CA. A profile in `~/.qod/config.toml` keeps it all:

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
QOD_WORKLOAD_AUDIENCE=api://warehouse.example.com uv run --project cli --extra azure \
  examples/python/workload_client.py --profile warehouse --workload azure
```

The example script signs with the kind its `--workload` names (`aws` unless told otherwise),
whatever the profile says. `workload_audience` and `workload_aws_region` set the audience and the
region in a profile. To sign in with a password on a profile that names a workload, pass
`--workload ""` or set `QOD_WORKLOAD=` (empty).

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

For Azure, the header is `authorization("azure", audience="api://warehouse.example.com")`. For
Google Cloud, `authorization("gcp", audience="warehouse.example.com")`.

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
qod tenant workload check acme --workload azure --audience api://warehouse.example.com
qod tenant workload check acme --workload gcp        # the audience defaults to the edge host
qod tenant workload check acme < proof.txt            # or reads a proof piped on stdin
```

which answers with the issuer, the identity (a role, an object id or a unique id), the mapping and
the user the proof resolves to, or the reason it fails (an expired proof, a region the issuer does
not list, no audience, a proof STS refuses (one signed for another audience), an identity no
mapping names, a disabled user, ...). For an Azure or a Google token it can also answer:

- `bad_signature`: the signature does not verify against the issuer's published keys, or the
  token is signed with an algorithm other than RS256/384/512 or ES256/384/512.
- `wrong_audience`, the usual one: the token's `aud` is not the issuer's audience. An Azure v2
  token carries the app registration's client id, a v1 token the App ID URI the workload asked
  for; a Google token the audience the workload asked for (`QOD_WORKLOAD_AUDIENCE`, else the
  Flight SQL host). Make the issuer's audience (or the deployment's `QOD_WORKLOAD_AUDIENCE` when
  the issuer names none) and the audience the workload requests the same.
- `missing_claim`: the token has no expiry (`exp`); for Azure no object id (`oid`) or tenant id
  (`tid`); for Google no subject (`sub`) of digits, a service account's unique id.
- `tenant_mismatch`: the token's `tid` is not the issuer's Entra tenant (Azure).
- `keys_unavailable`: the issuer's signing keys could not be fetched (retry): Google's from
  `www.googleapis.com`, or Microsoft's from `login.microsoftonline.com`, where an Entra tenant id
  Microsoft does not know fails too: check it.

The check opens no session and does not look at the pool. It sends the proof to the manager's REST
API, so the CLI sends it only to an `https://` manager URL or a plain `http://` one on the same host
(`localhost`, 127.0.0.0/8, `::1`), and refuses any other before it signs or reads a proof; the
console's Tenant > Workload identities checks a pasted proof only when the console itself is open
over HTTPS or on that host.

The other answers:

- A request the sign-in cannot take says what is wrong, as `UNAUTHENTICATED`: an edge without TLS,
  the `superuser` header, no `tenant` or `pool` header, sign-in turned off, or (once the proof
  signed in) a pool the tenant does not have.
- `UNAVAILABLE`, `the workload identity proof could not be verified right now; retry`: STS could not
  be reached, answered with a server error or throttled the manager, or the manager already has as
  many STS calls in flight as it allows; for an Azure or a Google token, the issuer's signing keys
  could not be fetched. Retry with a fresh proof.
- `UNAUTHORIZED`, `permission denied: ...`: the proof signed in, but the mapped user may not use the
  pool (a disabled user, or no grant on the pool), as for any tenant user.

## Security

- An AWS proof is a bearer credential for its window: up to 60 s after its signing time, which may
  be up to 5 minutes ahead of the manager's clock. Whoever holds it within that window opens
  sessions as the mapped user. It travels only over TLS (the check above also takes the loopback
  interface); never log it. Turning on botocore's DEBUG logging (the `botocore.auth` logger) in a
  program that signs proofs logs the canonical request and the signature, from which a proof can be
  rebuilt for its window.
- An Azure token is a bearer credential until its `exp` plus 60 s, the clock skew the manager
  allows, and a managed identity's token lasts up to 24 hours, unlike the 60 s of an AWS proof:
  whoever holds one opens sessions as its mapped user until then. Keep it to TLS and out of logs, as
  the qod CLI does. Apps whose tokens are signed with custom signing keys (claims-mapping policies)
  are not supported, nor are Azure sovereign clouds.
- A Google ID token is a bearer credential until its `exp` (one hour after it is minted) plus
  60 s: whoever holds one opens sessions as its mapped user until then. Deleting or disabling the
  service account stops no token Google already issued (the manager verifies it offline, against
  the published keys); removing its mapping refuses those sign-ins at once. A Google account's
  (a person's) ID token carries the same issuer: it signs in only if a mapping names its subject,
  so map service accounts' unique ids only.
- A workload session, opened from one proof, runs until the edge's session lifetime ends:
  `QOD_SESSION_TTL_SEC` (`quack-flightsql.sessionTtlSec`, default 3600 s) after its sign-in.
  Revoking the role's sessions in AWS (an `aws:TokenIssueTime` deny, deleting the role, changing its
  trust policy), or deleting or disabling the identity in Azure or the service account in Google
  Cloud, ends no open QoD session: removing the mapping or the issuer, disabling the user or
  revoking its grants does, at the session's next statement.
- Deleting or disabling an identity in Azure does not stop new sign-ins with a token Entra already
  issued either: the manager verifies a token offline, against the published keys, so the token
  signs in until its `exp` plus 60 s. Removing its mapping refuses those sign-ins at once.
- The manager checks an AWS proof's shape, date and region before it calls STS, but not its
  signature, which only STS can check. So a forged but well-formed AWS proof naming a tenant with a
  matching issuer makes the manager call STS, and a flood of them (at most 32 STS calls in flight,
  16 to one regional STS host) can slow genuine AWS sign-ins, or get them throttled and answered
  `UNAVAILABLE`, while it lasts; a tenant admin's dry run (`check`, console or CLI) uses the same
  STS exchange pool as sign-in.
- An anonymous caller needs no AWS credentials to tell, with a forged but well-formed proof, from
  the answer's time or from an `UNAVAILABLE` while STS is down, whether a tenant has an AWS issuer
  that accepts the proof's region and has an audience: the manager calls STS only once those checks
  pass. Likewise, a forged token naming an Entra tenant tells, from the answer's time (a fetch of
  the keys the manager does not hold yet) or from an `UNAVAILABLE` while the keys cannot be fetched,
  whether a tenant has an azure issuer for that Entra tenant with an audience. A forged token naming
  Google tells, the same ways, whether a tenant has a gcp issuer with an audience. However many
  forged tokens arrive, a replica refetches an issuer's keys at most twice per 30 s.
- A manager that cannot reach `login.microsoftonline.com` holds every sign-in through an azure
  issuer on that issuer's key set while it tries: a fetch waits up to 5 s, the other sign-ins
  through the issuer up to 15 s, and forged tokens with fresh key ids can keep it so, holding the
  manager's Flight SQL threads. Open egress from every manager replica to
  `login.microsoftonline.com`, or register no azure issuer on a manager without it. The same holds
  for gcp issuers and `www.googleapis.com`.
- A workload session never runs the manager's SQL admin statements (`CREATE USER`, `GRANT`, ...):
  they go to the node as ordinary SQL, as on a personal access token's session.
- The native Quack front door (port 9494) does not take workload proofs.

## Wire format

For a client in another language (the ADBC Flight SQL driver of Go and R takes the same options),
an AWS proof:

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

An Azure proof is `qod_wi_v1_jwt_<compact JWS>`: the Entra access token for the issuer's audience
(the scope `<audience>/.default`), as Entra issued it, at most 16384 characters, prefix included.
It is signed with RS256/384/512 or ES256/384/512 and must carry `iss`
(`https://login.microsoftonline.com/<tid>/v2.0` or `https://sts.windows.net/<tid>/`), `exp` (`exp`
and `nbf` are judged with 60 s of skew), `aud`, `tid` and `oid`. Send
`authorization: Bearer qod_wi_v1_jwt_<token>` with the `tenant` and `pool` call headers, over TLS,
as for an AWS proof.

A Google Cloud proof is `qod_wi_v1_jwt_<ID token>`, the token Google signs for the service
account with `aud` the issuer's effective audience (the metadata server's
`/computeMetadata/v1/instance/service-accounts/default/identity?audience=<audience>`, or IAM
`generateIdToken`), at most 16384 characters with the prefix, sent like an Azure proof.

Checked live against Google Cloud (December 2026): a Compute Engine VM's metadata server issues
an RS256 token with `iss` `https://accounts.google.com`, `sub` the service account's unique id and
a lifetime of 3600 s, and Google's discovery document names
`https://www.googleapis.com/oauth2/v3/certs`; `qod sql --workload gcp` signs in from that VM; a
check names `wrong_audience` for another audience and `no_mapping` once the mapping is removed;
`GOOGLE_APPLICATION_CREDENTIALS` naming a key file or the impersonation file signs in, the latter
with only `roles/iam.serviceAccountOpenIdTokenCreator`; and a gcloud user login is refused, whether
left at gcloud's default path or named by the variable. Cloud Run, Cloud Functions and GKE workload
identity have not been tried.
