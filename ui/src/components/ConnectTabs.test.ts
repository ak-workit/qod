import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ConnectTabs from './ConnectTabs';

const cfg = { flightSqlHost: 'qod.example', flightSqlPort: 31338, flightSqlTls: true };
const withQuack = { ...cfg, quackEnabled: true, quackHost: 'qod.example', quackPort: 9494, quackTls: false };
const render = (who: { superuser: boolean; staff: boolean }, extra: Record<string, unknown> = {}) =>
  renderToStaticMarkup(createElement(ConnectTabs, {
    cred: { kind: 'token', token: 'qod_pat_TEST' }, tenant: 'acme', origin: 'https://qod.example',
    pools: [{ tenant: 'acme', tenantDb: 'acme_db', pool: 'default', status: 'ok' }],
    scope: {}, clientConfig: cfg, who, mcpOAuth: null, ...extra,
  }));
const tenantUser = { superuser: false, staff: false };

describe('ConnectTabs', () => {
  it('gives a tenant user 9 tabs without the front door, Claude Code selected with the token', () => {
    const html = render(tenantUser);
    expect(html.match(/role="tab"/g)).toHaveLength(9);
    expect(html).toMatch(/role="tab"[^>]*aria-selected="true"[^>]*>Claude Code</);
    expect(html).toContain('>ODBC<');
    expect(html).not.toContain('>DuckDB<');
    expect(html).toContain('role="tabpanel"');
    expect(html).toContain('claude mcp add');
    expect(html).toContain('qod_pat_TEST');
    expect(html).toContain('Skip certificate verification');
  });
  it('adds the DuckDB tab while the front door is on', () => {
    const html = render(tenantUser, { clientConfig: withQuack });
    expect(html.match(/role="tab"/g)).toHaveLength(10);
    expect(html).toContain('>DuckDB<');
  });
  it('notes on DuckDB that the front door takes a password', () => {
    const html = render(tenantUser, { clientConfig: withQuack, initialTool: 'duckdb', pool: 'bi' });
    expect(html).toContain('The DuckDB front door takes your user name and password, not a token.');
    expect(html).toContain('DISABLE_SSL true');
    expect(html).not.toContain('qod_pat_TEST');
  });
  it('puts a copy icon on each setup snippet, after its code', () => {
    const html = render(tenantUser);
    const snips = [...html.matchAll(/<div class="connect-snip">(.*?)<\/div><\/div>/g)].map(m => m[1]);
    expect(snips.length).toBeGreaterThan(0);
    for (const s of snips) {
      expect(s).toMatch(/<div class="snip-box"><pre>.*<\/pre><button [^>]*class="icon-btn copy-icon-btn snip-copy"[^>]*aria-label="Copy [^"]+"/s);
    }
  });
  it('gives a superuser token only the 4 MCP tabs and no SQL controls', () => {
    const html = render({ superuser: true, staff: false });
    expect(html.match(/role="tab"/g)).toHaveLength(4);
    expect(html).not.toContain('Skip certificate verification');
  });
  it('gives a superuser password the FlightSQL tabs and DuckDB, Python first, no token', () => {
    const html = render({ superuser: true, staff: false },
      { cred: { kind: 'password', superuser: true }, clientConfig: withQuack, pool: 'bi' });
    expect(html.match(/role="tab"/g)).toHaveLength(4);
    expect(html).toMatch(/role="tab"[^>]*aria-selected="true"[^>]*>Python \/ notebook</);
    expect(html).toContain('superuser');
    expect(html).toContain('&lt;password&gt;');
    expect(html).not.toContain('qod_pat');
    expect(html).toContain('Skip certificate verification');
  });
  it('renders nothing for staff', () => {
    expect(render({ superuser: false, staff: true })).toBe('');
  });
  it('offers a pool select when no pool is given', () => {
    expect(render(tenantUser)).toContain('<label>Pool<select');
  });
  it('uses a given pool for the setups and offers no pool select', () => {
    const html = render(tenantUser, { pool: 'etl', initialTool: 'cli' });
    expect(html).not.toContain('<label>Pool<select');
    expect(html).toContain('--pool etl');
    expect(html).toContain('Skip certificate verification');
  });
  it('notes on dbt that a read-only token cannot write, and only there', () => {
    const note = 'This token is read-only: dbt models and loads need a read-and-write token.';
    expect(render(tenantUser, { readOnly: true, initialTool: 'dbt' })).toContain(note);
    expect(render(tenantUser, { readOnly: false, initialTool: 'dbt' })).not.toContain(note);
    expect(render(tenantUser, { readOnly: true, initialTool: 'cursor' })).not.toContain(note);
    expect(render(tenantUser, { readOnly: true })).not.toContain(note);
  });
  it('notes on Claude Code the tenant URL that needs no token, while the manager offers OAuth', () => {
    const html = render(tenantUser, {
      clientConfig: { ...cfg, mcpOAuthIssuer: 'https://qod.example' }, initialTool: 'claude-code',
    });
    expect(html).toContain(
      'Clients that sign in with OAuth need no token: add https://qod.example/mcp/t/acme instead.');
  });
  it('carries the OAuth note on every MCP tab that signs in with OAuth while the tenant allows it', () => {
    for (const initialTool of ['claude-code', 'claude-desktop', 'mcp']) {
      expect(render(tenantUser, {
        clientConfig: { ...cfg, mcpOAuthIssuer: 'https://qod.example' }, initialTool, mcpOAuth: true,
      })).toContain('add https://qod.example/mcp/t/acme instead.');
    }
  });
  it('names no tenant URL on any MCP tab once the tenant turned OAuth sign-in off', () => {
    for (const initialTool of ['claude-code', 'claude-desktop', 'mcp']) {
      const html = render(tenantUser, {
        clientConfig: { ...cfg, mcpOAuthIssuer: 'https://qod.example' }, initialTool, mcpOAuth: false,
      });
      expect(html).not.toContain('sign in with OAuth');
      expect(html).not.toContain('/mcp/t/acme');
    }
  });
  it('carries no OAuth note without an issuer, nor for a superuser', () => {
    expect(render(tenantUser, { initialTool: 'claude-code' })).not.toContain('sign in with OAuth');
    expect(render({ superuser: true, staff: false }, {
      clientConfig: { ...cfg, mcpOAuthIssuer: 'https://qod.example' }, initialTool: 'claude-code',
    })).not.toContain('sign in with OAuth');
  });
});
