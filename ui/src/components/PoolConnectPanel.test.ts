import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { PoolConnectCard } from './PoolConnectPanel';

const cfg = {
  flightSqlHost: 'qod.example', flightSqlPort: 31338, flightSqlTls: true,
  quackEnabled: true, quackHost: 'qod.example', quackPort: 9494, quackTls: false,
};
const render = (superuser: boolean) => renderToStaticMarkup(createElement(MemoryRouter, null,
  createElement(PoolConnectCard, {
    tenant: 'acme', tenantDb: 'tpch', pool: 'bi', origin: 'https://qod.example', superuser, clientConfig: cfg,
  })));

describe('PoolConnectCard', () => {
  it('shows the pool database and pool read only', () => {
    for (const su of [false, true]) {
      const html = render(su);
      expect(html).toMatch(/<label>Database<input type="text"[^>]*readonly=""[^>]*value="tpch"/);
      expect(html).toMatch(/<label>Pool<input type="text"[^>]*readonly=""[^>]*value="bi"/);
    }
  });
  it('gives a tenant admin every setup with the token placeholder, and creates no token', () => {
    const html = render(false);
    expect(html.match(/role="tab"/g)).toHaveLength(10);
    expect(html).toContain('&lt;YOUR_TOKEN&gt;');
    expect(html).toContain('claude mcp add');
    expect(html).toContain('Manage access tokens');
    expect(html).not.toContain('<label>Token<select');
    expect(html).not.toMatch(/>Create token</);
    expect(html).not.toContain('<label>Name<input');
  });
  it('gives a superuser the password setups with the superuser flag, and no token', () => {
    const html = render(true);
    expect(html.match(/role="tab"/g)).toHaveLength(4);
    expect(html).toMatch(/role="tab"[^>]*aria-selected="true"[^>]*>Python \/ notebook</);
    expect(html).toContain('hdr + &quot;superuser&quot;: &quot;true&quot;,');
    expect(html).toContain('&lt;password&gt;');
    expect(html).not.toContain('YOUR_TOKEN');
    expect(html).not.toContain('Manage access tokens');
  });
});
