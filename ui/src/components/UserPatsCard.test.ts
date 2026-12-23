import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import type { PatEntry } from '../api/types';
import { UserPatsBody, UserPatsTable } from './UserPatsCard';

const live: PatEntry = {
  id: 'pat-1', name: 'laptop', createdAt: '2026-12-21T10:00:00Z', expiresAt: null,
  lastUsedAt: null, revoked: false, scope: { verbCeiling: 'RO' },
};
const gone: PatEntry = { ...live, id: 'pat-2', name: 'old', revoked: true };
const render = (tokens: PatEntry[]) =>
  renderToStaticMarkup(createElement(UserPatsTable, { tokens, onRevoke: () => {} }));

describe('UserPatsTable', () => {
  it('lists each token with its name, scope, dates and state', () => {
    const html = render([live, gone]);
    expect(html).toContain('laptop');
    expect(html).toContain('RO');
    expect(html).toContain('never');
    expect(html).toContain('active');
    expect(html).toContain('revoked');
  });

  it('offers Revoke on a live token only', () => {
    const html = render([live, gone]);
    expect(html).toContain('aria-label="Revoke laptop"');
    expect(html).not.toContain('aria-label="Revoke old"');
  });

  it('says when there is none', () => {
    expect(render([])).toContain('This user has no personal access token.');
  });
});

describe('UserPatsBody', () => {
  const body = (rows: PatEntry[] | null, error: string | null) =>
    renderToStaticMarkup(createElement(UserPatsBody, { rows, error, onRevoke: () => {} }));
  it('says Loading while the first read is out', () => {
    expect(body(null, null)).toContain('Loading...');
  });
  it('shows a failed list as its error alone, never Loading', () => {
    const html = body(null, 'server unreachable');
    expect(html).toContain('Error: server unreachable');
    expect(html).not.toContain('Loading...');
  });
  it('keeps the list under an error', () => {
    const html = body([live], 'no such personal access token');
    expect(html).toContain('Error: no such personal access token');
    expect(html).toContain('laptop');
  });
});
