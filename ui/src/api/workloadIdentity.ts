import type {
  UserResponse,
  WorkloadCheckResponse,
  WorkloadDefaults,
  WorkloadIssuer,
  WorkloadIssuerCreateRequest,
} from './types';

/** What the Add issuer dialog holds: the regions as typed. */
export interface IssuerForm {
  name: string;
  kind: string;
  regions: string;
  audience: string;
}

export const EMPTY_ISSUER_FORM: IssuerForm = { name: '', kind: 'aws', regions: '', audience: '' };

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

/** The forms the Add issuer dialog can start from: AWS on the deployment's regions, then each of
  * the operator's presets (QOD's `workloadIdentity.presets`). */
export function issuerPresets(defaults: WorkloadDefaults): { label: string; form: IssuerForm }[] {
  return [
    { label: 'AWS', form: { ...EMPTY_ISSUER_FORM, name: 'aws', regions: defaults.awsRegions.join(', ') } },
    ...defaults.presets.map(p => ({
      label: p.name,
      form: { name: p.name, kind: p.kind, regions: regionsOf(p.config).join(', '), audience: p.audience ?? '' },
    })),
  ];
}

export function issuerFormReady(form: IssuerForm): boolean {
  return form.name.trim() !== '' && parseRegions(form.regions).length > 0;
}

/** The create request for `form`; an empty audience is left out (the deployment's applies). */
export function issuerCreateRequest(tenant: string, form: IssuerForm): WorkloadIssuerCreateRequest {
  const audience = form.audience.trim();
  return {
    tenant,
    name: form.name.trim(),
    kind: form.kind,
    config: { regions: parseRegions(form.regions) },
    ...(audience ? { audience } : {}),
  };
}

/** The users a mapping may name, from the `?tenant=<id>`-scoped `/api/user/list`. What holds a
  * mapping to the tenant's own user is the server: `createWorkloadMapping` accepts only a user of
  * the tenant. Each row's `tenant` is the tenant's display name, not its id, so it is never compared
  * with the scope; a row with none (a superuser or staff) is never offered. */
export function mappableUsers(users: UserResponse[]): UserResponse[] {
  return users.filter(u => u.tenant != null);
}

/** The subject a mapping of `issuer` names: for an aws issuer, a role ARN in the issuer's own
  * partition (its key is `aws:<partition>`); null for another kind or no issuer. */
export function subjectHint(issuer: WorkloadIssuer | undefined): string | null {
  if (issuer?.kind !== 'aws') return null;
  const partition = (issuer.issuerKey.startsWith('aws:') ? issuer.issuerKey.slice('aws:'.length) : '') || '<partition>';
  return `arn:${partition}:iam::<account>:role/<name>`;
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
