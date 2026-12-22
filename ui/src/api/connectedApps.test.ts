import { describe, expect, it } from 'vitest';
import type { OAuthGrantEntry } from './types';
import { accessWords, appLabel, grantState, optOutConfirmText, showConnectedApps } from './connectedApps';

const g = (over: Partial<OAuthGrantEntry> = {}): OAuthGrantEntry => ({
  id: 'oag-1', userId: 'u-1', username: 'alice', tenant: 'acme',
  clientId: 'https://claude.ai/oauth/mcp-oauth-client-metadata', clientHost: 'claude.ai', clientName: 'Claude',
  access: 'RO', createdAt: '2026-12-21T10:00:00Z', lastUsedAt: null, capAt: '2027-03-21T10:00:00Z',
  live: true, revokedAt: null, revokedReason: null,
  ...over,
});

describe('appLabel', () => {
  it('names the client by the name it gave, with its host, else by its host', () => {
    expect(appLabel(g())).toBe('Claude (claude.ai)');
    expect(appLabel(g({ clientName: null }))).toBe('claude.ai');
    expect(appLabel(g({ clientName: '  ' }))).toBe('claude.ai');
  });
});

describe('accessWords', () => {
  it('says what each access level allows', () => {
    expect(accessWords('RO')).toBe('Read only');
    expect(accessWords('RW')).toBe('Read and write');
    expect(accessWords('X')).toBe('X');
  });
});

describe('grantState', () => {
  it('reads live, revoked with its reason, and stopped for a grant that is neither', () => {
    expect(grantState(g())).toBe('active');
    expect(grantState(g({ live: false, revokedAt: '2026-12-21T11:00:00Z', revokedReason: 'user' }))).toBe('revoked by its user');
    expect(grantState(g({ live: false, revokedAt: '2026-12-21T11:00:00Z', revokedReason: 'admin' }))).toBe('revoked by an admin');
    expect(grantState(g({ live: false, revokedAt: '2026-12-21T11:00:00Z', revokedReason: 'opt_out' }))).toBe('revoked: the tenant turned OAuth off');
    expect(grantState(g({ live: false, revokedAt: '2026-12-21T11:00:00Z', revokedReason: 'client' }))).toBe('signed out by the client');
    expect(grantState(g({ live: false, revokedAt: '2026-12-21T11:00:00Z', revokedReason: 'cap' }))).toBe('expired');
    expect(grantState(g({ live: false, revokedAt: '2026-12-21T11:00:00Z', revokedReason: 'idle' }))).toBe('expired (unused)');
    expect(grantState(g({ live: false, revokedAt: '2026-12-21T11:00:00Z', revokedReason: 'reuse' }))).toBe('revoked: a used refresh token came back');
    expect(grantState(g({ live: false }))).toBe('inactive');
  });
});

describe('showConnectedApps', () => {
  it('shows the card when the feature is on, or when grants remain to see', () => {
    expect(showConnectedApps('https://qod.example', [])).toBe(true);
    expect(showConnectedApps(null, [])).toBe(false);
    expect(showConnectedApps(undefined, [g({ live: false })])).toBe(true);
  });
});

describe('optOutConfirmText', () => {
  it('says what turning OAuth off ends and what it does not bring back', () => {
    expect(optOutConfirmText('Acme')).toBe(
      'Turn off OAuth sign-in for chat clients in Acme? Every connected chat client is signed out at once and its running statements end. Turning it back on restores none of them. Personal access tokens keep working.'
    );
  });
});
