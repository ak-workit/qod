import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import type { OAuthGrantEntry } from '../api/types';
import { ConnectedAppsBody, ConnectedAppsTable, revokeAndReload } from './ConnectedAppsCard';

const live: OAuthGrantEntry = {
  id: 'oag-1', userId: 'u-1', username: 'alice', tenant: 'acme', clientId: 'https://claude.ai/c',
  clientHost: 'claude.ai', clientName: 'Claude', access: 'RO', createdAt: '2026-12-21T10:00:00Z',
  lastUsedAt: null, capAt: null, live: true, revokedAt: null, revokedReason: null,
};
const gone: OAuthGrantEntry = { ...live, id: 'oag-2', live: false, revokedAt: '2026-12-21T11:00:00Z', revokedReason: 'admin', access: 'RW' };
const render = (grants: OAuthGrantEntry[], who: 'mine' | 'user' = 'mine') =>
  renderToStaticMarkup(createElement(ConnectedAppsTable, { grants, who, onRevoke: () => {} }));

describe('ConnectedAppsTable', () => {
  it('lists each grant with its client, access, dates and state', () => {
    const html = render([live, gone]);
    expect(html).toContain('Claude (claude.ai)');
    expect(html).toContain('Read only');
    expect(html).toContain('Read and write');
    expect(html).toContain('never');
    expect(html).toContain('revoked by an admin');
  });

  it('offers Revoke on a live grant only', () => {
    const html = render([live, gone]);
    expect(html.match(/aria-label="Revoke Claude \(claude.ai\)"/g)?.length).toBe(1);
  });

  it('says how to connect one when there is none, to the user only', () => {
    expect(render([])).toContain('No chat client is connected. Quick Connect shows how to add one.');
    expect(render([], 'user')).toContain('No chat client is connected for this user.');
  });

  it('never shows a token', () => {
    expect(render([live, gone])).not.toMatch(/qod_o[art]t_|qod_oac_/);
  });
});

describe('ConnectedAppsBody', () => {
  const body = (rows: OAuthGrantEntry[] | null, error: string | null) =>
    renderToStaticMarkup(createElement(ConnectedAppsBody, { rows, error, who: 'mine', onRevoke: () => {} }));
  it('says Loading while the first read is out', () => {
    expect(body(null, null)).toContain('Loading...');
  });
  it('shows a failed list as its error alone, never Loading', () => {
    const html = body(null, 'server unreachable');
    expect(html).toContain('Error: server unreachable');
    expect(html).not.toContain('Loading...');
  });
  it('keeps the list under an error', () => {
    const html = body([live], 'no such grant');
    expect(html).toContain('Error: no such grant');
    expect(html).toContain('Claude (claude.ai)');
  });
});

describe('revokeAndReload', () => {
  it('reads the list again after a failed revoke and keeps its error shown', async () => {
    const calls: string[] = [];
    let error: string | null = null;
    const setError = (e: string | null) => { calls.push(`error:${e}`); error = e; };
    await revokeAndReload(
      async () => { calls.push('revoke'); throw new Error('no such grant'); },
      async () => { calls.push('reload'); setError(null); },
      setError,
    );
    expect(calls).toEqual(['revoke', 'reload', 'error:null', 'error:Error: no such grant']);
    expect(error).toBe('Error: no such grant');
  });
  it('reads the list again after a revoke that worked, and sets no error', async () => {
    const calls: string[] = [];
    await revokeAndReload(
      async () => { calls.push('revoke'); },
      async () => { calls.push('reload'); },
      e => { calls.push(`error:${e}`); },
    );
    expect(calls).toEqual(['revoke', 'reload']);
  });
});
