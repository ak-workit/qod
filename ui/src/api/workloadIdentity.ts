import type {
  UserResponse,
  WorkloadCheckResponse,
  WorkloadDefaults,
  WorkloadIssuer,
  WorkloadIssuerCreateRequest,
} from './types';

/** What the Add issuer dialog holds: the regions as typed (aws), the Entra tenant id (azure); a gcp issuer holds neither. */
export interface IssuerForm {
  name: string;
  kind: string;
  regions: string;
  entraTenantId: string;
  audience: string;
}

export const EMPTY_ISSUER_FORM: IssuerForm = { name: '', kind: 'aws', regions: '', entraTenantId: '', audience: '' };

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Regions typed as a list: commas or spaces between them, each trimmed, none twice. */
export function parseRegions(text: string): string[] {
  const out: string[] = [];
  for (const part of text.split(/[\s,]+/)) {
    const region = part.trim();
    if (region && !out.includes(region)) out.push(region);
  }
  return out;
}

/** The string regions of an issuer's or a preset's config. */
export function regionsOf(config: Record<string, unknown>): string[] {
  const regions = config.regions;
  return Array.isArray(regions) ? regions.filter((r): r is string => typeof r === 'string') : [];
}

/** The Entra tenant id of an azure issuer's or preset's config, else ''. */
export function entraTenantIdOf(config: Record<string, unknown>): string {
  return typeof config.entraTenantId === 'string' ? config.entraTenantId : '';
}

/** The forms the Add issuer dialog can start from: one per built-in kind the server verifies
  * (AWS on the deployment's regions, Azure, Google Cloud), then each of the operator's presets (QOD's
  * `workloadIdentity.presets`). */
export function issuerPresets(defaults: WorkloadDefaults): { label: string; form: IssuerForm }[] {
  const builtins = [
    { label: 'AWS', form: { ...EMPTY_ISSUER_FORM, name: 'aws', regions: defaults.awsRegions.join(', ') } },
    { label: 'Azure', form: { ...EMPTY_ISSUER_FORM, name: 'azure', kind: 'azure' } },
    { label: 'Google Cloud', form: { ...EMPTY_ISSUER_FORM, name: 'gcp', kind: 'gcp' } },
  ].filter(p => defaults.kinds.includes(p.form.kind));
  return [
    ...builtins,
    ...defaults.presets.map(p => ({
      label: p.name,
      form: {
        name: p.name,
        kind: p.kind,
        regions: regionsOf(p.config).join(', '),
        entraTenantId: entraTenantIdOf(p.config),
        audience: p.audience ?? '',
      },
    })),
  ];
}

export function issuerFormReady(form: IssuerForm): boolean {
  if (form.name.trim() === '') return false;
  if (form.kind === 'gcp') return true;
  if (form.kind === 'azure') return GUID.test(form.entraTenantId.trim().toLowerCase());
  return parseRegions(form.regions).length > 0;
}

function issuerConfig(form: IssuerForm): Record<string, unknown> {
  if (form.kind === 'gcp') return {};
  return form.kind === 'azure'
    ? { entraTenantId: form.entraTenantId.trim().toLowerCase() }
    : { regions: parseRegions(form.regions) };
}

/** The create request for `form`; an empty audience is left out (the deployment's applies). */
export function issuerCreateRequest(tenant: string, form: IssuerForm): WorkloadIssuerCreateRequest {
  const audience = form.audience.trim();
  return {
    tenant,
    name: form.name.trim(),
    kind: form.kind,
    config: issuerConfig(form),
    ...(audience ? { audience } : {}),
  };
}

/** What an issuer trusts, for its table row. */
export function issuerConfigText(issuer: WorkloadIssuer): string {
  if (issuer.kind === 'aws') return regionsOf(issuer.config).join(', ');
  if (issuer.kind === 'azure') return `Entra tenant ${entraTenantIdOf(issuer.config)}`;
  if (issuer.kind === 'gcp') return 'Google-signed ID tokens';
  return JSON.stringify(issuer.config);
}

/** The users a mapping may name, from the `?tenant=<id>`-scoped `/api/user/list`. What holds a
  * mapping to the tenant's own user is the server: `createWorkloadMapping` accepts only a user of
  * the tenant. Each row's `tenant` is the tenant's display name, not its id, so it is never compared
  * with the scope; a row with none (a superuser or staff) is never offered. */
export function mappableUsers(users: UserResponse[]): UserResponse[] {
  return users.filter(u => u.tenant != null);
}

/** Where a mapping of an issuer's kind finds its subject, with an example of it. */
export interface SubjectHint {
  example: string;
  where: string;
}

/** For an aws issuer, a role ARN in the issuer's own partition (its key is `aws:<partition>`);
  * for an azure issuer, the identity's object id; for a gcp issuer, the service account's unique id;
  * null for another kind or no issuer. */
export function subjectHint(issuer: WorkloadIssuer | undefined): SubjectHint | null {
  if (issuer?.kind === 'aws') {
    const partition = (issuer.issuerKey.startsWith('aws:') ? issuer.issuerKey.slice('aws:'.length) : '') || '<partition>';
    return {
      example: `arn:${partition}:iam::<account>:role/<name>`,
      where: 'The role ARN, or the Arn that aws sts get-caller-identity prints on the workload',
    };
  }
  if (issuer?.kind === 'azure') {
    return {
      example: '<object id, a GUID>',
      where:
        'The object (principal) id of the managed identity or service principal, not an application (client) id ' +
        '(user-assigned: az identity show --name <identity> --resource-group <group> --query principalId -o tsv; ' +
        'system-assigned, from its resource, for example az vm identity show --name <vm> --resource-group <group> ' +
        '--query principalId -o tsv; service principal: az ad sp show --id <app id> --query id -o tsv)',
    };
  }
  if (issuer?.kind === 'gcp') {
    return {
      example: '<unique id, 21 digits>',
      where:
        "The service account's unique id, never its email (an email can name another account once the first is " +
        "deleted): gcloud iam service-accounts describe <email> --format='value(uniqueId)'",
    };
  }
  return null;
}

/** What a blank audience means for a new azure issuer: the deployment's audience (the REST
  * defaults' `audience`), which an Entra token carries only when it is the app's Application ID
  * URI or client id. */
export function azureAudienceNote(deploymentAudience: string | null | undefined): string {
  return deploymentAudience
    ? `Left blank, the deployment's audience ${deploymentAudience} applies: that works only if it is the app's Application ID URI or client id.`
    : 'Required: the deployment sets no audience.';
}

/** A warning for an issuer no proof can sign in through, else null. */
export function audienceNote(issuer: WorkloadIssuer): string | null {
  return issuer.effectiveAudience
    ? null
    : 'No audience: set one on the issuer or QOD_WORKLOAD_AUDIENCE on the manager, else every sign-in through it is refused.';
}

/** One line saying what a checked proof resolves to, or why it is refused. */
export function checkLine(r: WorkloadCheckResponse): string {
  if (r.ok) return `Signs in as ${r.user} through ${r.issuer} (${r.subject}).`;
  return r.explanation ?? `Refused: ${r.reason ?? 'unknown reason'}`;
}

/** Whether a console at `href` may send a proof: over HTTPS, or over plain HTTP to this host only
 *  (`localhost`, 127.0.0.0/8, ::1), whose traffic never reaches a network. A proof signs in as its
 *  user until it expires. The CLI's `may_carry_proofs` (cli/src/qod_cli/workload.py) applies the
 *  same rule. */
export function mayCarryProofs(href: string): boolean {
  let url: URL;
  try {
    url = new URL(href);
  } catch {
    return false;
  }
  if (url.protocol === 'https:') return url.hostname !== '';
  if (url.protocol !== 'http:') return false;
  const host = url.hostname;
  if (host === 'localhost' || host === '[::1]') return true;
  // The URL parser writes an IPv4 host as four decimal numbers; a name never matches.
  const octets = host.split('.');
  return octets.length === 4 && octets[0] === '127' && octets.every(o => /^\d{1,3}$/.test(o) && Number(o) <= 255);
}
