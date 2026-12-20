import { describe, expect, it } from 'vitest';
import { ssoStartUrl } from './ssoStart';

/** The query of a start URL, decoded as the manager reads it. */
function query(url: string): URLSearchParams {
  const [path, q] = url.split('?');
  expect(path).toBe('/api/auth/oidc/start');
  return new URLSearchParams(q);
}

describe('ssoStartUrl', () => {
  it('returns to the deep page a tenant sign-in started from', () => {
    const q = query(ssoStartUrl('acme', '/ui/t/acme/pools', ''));
    expect(q.get('tenant')).toBe('acme');
    expect(q.get('returnTo')).toBe('/ui/t/acme/pools');
  });

  it('names no tenant for the system login', () => {
    const q = query(ssoStartUrl(undefined, '/ui/', ''));
    expect(q.has('tenant')).toBe(false);
    expect(q.get('returnTo')).toBe('/ui/');
  });

  it('keeps the page query but not the error a failed sign-in came back with', () => {
    const q = query(ssoStartUrl('acme', '/ui/', '?tenant=acme&error=not_provisioned'));
    expect(q.get('returnTo')).toBe('/ui/?tenant=acme');
  });

  it('leaves no dangling question mark when the error was the only parameter', () => {
    const q = query(ssoStartUrl(undefined, '/ui/', '?error=idp_error'));
    expect(q.get('returnTo')).toBe('/ui/');
  });

  it('carries an encoded path back as the browser had it', () => {
    const q = query(ssoStartUrl('acme', '/ui/t/acme/catalog/sales%20db/main', ''));
    expect(q.get('returnTo')).toBe('/ui/t/acme/catalog/sales%20db/main');
  });
});
