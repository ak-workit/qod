import type { OAuthGrantEntry } from './types';

/** The client a grant was given to: the name it gave, with its host, else its host. */
export function appLabel(g: OAuthGrantEntry): string {
  const name = g.clientName?.trim();
  return name ? `${name} (${g.clientHost})` : g.clientHost;
}

export function accessWords(access: string): string {
  if (access === 'RO') return 'Read only';
  if (access === 'RW') return 'Read and write';
  return access;
}

const REASONS: Record<string, string> = {
  user: 'revoked by its user',
  admin: 'revoked by an admin',
  opt_out: 'revoked: the tenant turned OAuth off',
  client: 'signed out by the client',
  cap: 'expired',
  idle: 'expired (unused)',
  reuse: 'revoked: a used refresh token came back',
};

/** What a grant row says of its state. A grant neither live nor revoked is one the server stopped
  * honouring for another reason (its user or its tenant disabled, or lapsed before the sweep marks
  * it): it reads inactive. */
export function grantState(g: OAuthGrantEntry): string {
  if (g.live) return 'active';
  if (g.revokedAt) return REASONS[g.revokedReason ?? ''] ?? 'revoked';
  return 'inactive';
}

/** The card shows while chat clients may sign in, and while any grant remains to list. */
export function showConnectedApps(issuer: string | null | undefined, grants: OAuthGrantEntry[]): boolean {
  return !!issuer || grants.length > 0;
}

export function optOutConfirmText(tenantName: string): string {
  return `Turn off OAuth sign-in for chat clients in ${tenantName}? Every connected chat client is signed out at once and its running statements end. Turning it back on restores none of them. Personal access tokens keep working.`;
}
