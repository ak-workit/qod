import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import type { OAuthGrantEntry } from '../api/types';
import { ConnectedAppsTable } from './ConnectedAppsCard';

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
