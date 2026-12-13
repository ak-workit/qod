import { describe, expect, it } from 'vitest';
import { flightSqlUrlFor, poolChoices, quackFor, reachableHost, setupToolsFor } from './access';

describe('setupToolsFor', () => {
  const tenantUser = { superuser: false, staff: false };
  const su = { superuser: true, staff: false };
  const staff = { superuser: false, staff: true };
  it('gives a tenant user every tool with a token, Claude Code first, DuckDB only with the front door', () => {
    expect(setupToolsFor(tenantUser, 'token', true)).toEqual([
      'claude-code', 'claude-desktop', 'cursor', 'mcp', 'python', 'jdbc', 'odbc', 'duckdb', 'dbt', 'cli',
    ]);
    const off = setupToolsFor(tenantUser, 'token', false);
    expect(off).toHaveLength(9);
    expect(off).not.toContain('duckdb');
  });
  it('gives a superuser only the MCP tools with a token', () => {
    expect(setupToolsFor(su, 'token', true)).toEqual(['claude-code', 'claude-desktop', 'cursor', 'mcp']);
  });
  it('gives a password the FlightSQL tools and DuckDB', () => {
    expect(setupToolsFor(su, 'password', true)).toEqual(['python', 'jdbc', 'odbc', 'duckdb']);
    expect(setupToolsFor(su, 'password', false)).toEqual(['python', 'jdbc', 'odbc']);
    expect(setupToolsFor(tenantUser, 'password', true)).toEqual(['python', 'jdbc', 'odbc', 'duckdb']);
  });
  it('gives staff none', () => {
    expect(setupToolsFor(staff, 'token', true)).toEqual([]);
    expect(setupToolsFor(staff, 'password', true)).toEqual([]);
  });
});

describe('poolChoices', () => {
  const pools = [
    { tenant: 'acme', tenantDb: 'acme_a', pool: 'p1', status: 'ok' },
    { tenant: 'acme', tenantDb: 'acme_b', pool: 'p2', status: 'ok' },
    { tenant: 'acme', tenantDb: 'acme_b', pool: 'p3', status: 'ok' },
  ];
  it('uses the token pools axis when set', () => {
    expect(poolChoices(pools, { pools: ['x', 'y'] })).toEqual(['x', 'y']);
  });
  it('uses every profile pool when unrestricted', () => {
    expect(poolChoices(pools, {})).toEqual(['p1', 'p2', 'p3']);
    expect(poolChoices(pools, undefined)).toEqual(['p1', 'p2', 'p3']);
  });
  it('narrows to the databases axis', () => {
    expect(poolChoices(pools, { databases: ['acme_b'] })).toEqual(['p2', 'p3']);
  });
  it('is empty when nothing matches', () => {
    expect(poolChoices(pools, { databases: ['nope'] })).toEqual([]);
    expect(poolChoices(pools, { pools: [] })).toEqual([]);
  });
});

describe('reachableHost', () => {
  it('keeps a real host', () => {
    expect(reachableHost('db.example', 'ui.example')).toBe('db.example');
  });
  it('uses the page host for a missing or wildcard bind address', () => {
    for (const h of [undefined, '', '0.0.0.0', '::', '0:0:0:0:0:0:0:0']) {
      expect(reachableHost(h, 'ui.example'), String(h)).toBe('ui.example');
    }
  });
});

describe('flightSqlUrlFor', () => {
  it('uses the configured host', () => {
    expect(flightSqlUrlFor({ flightSqlHost: 'db.example', flightSqlPort: 31338, flightSqlTls: true }, 'ui.example'))
      .toBe('grpc+tls://db.example:31338');
  });
  it('falls back to the page host when empty or a wildcard', () => {
    expect(flightSqlUrlFor({ flightSqlHost: '', flightSqlPort: 1, flightSqlTls: false }, 'ui.example')).toBe('grpc://ui.example:1');
    expect(flightSqlUrlFor({ flightSqlHost: '0.0.0.0', flightSqlPort: 2, flightSqlTls: true }, 'ui.example')).toBe('grpc+tls://ui.example:2');
    expect(flightSqlUrlFor({ flightSqlHost: '::', flightSqlPort: 3, flightSqlTls: false }, 'ui.example')).toBe('grpc://ui.example:3');
  });
});

describe('quackFor', () => {
  const edge = { flightSqlHost: 'db.example', flightSqlPort: 31338, flightSqlTls: true };
  it('is null while the front door is off or has no port', () => {
    expect(quackFor(edge, 'ui.example')).toBeNull();
    expect(quackFor({ ...edge, quackEnabled: false, quackPort: 9494 }, 'ui.example')).toBeNull();
    expect(quackFor({ ...edge, quackEnabled: true, quackPort: 0 }, 'ui.example')).toBeNull();
  });
  it('gives the reachable host, the port and TLS', () => {
    expect(quackFor({ ...edge, quackEnabled: true, quackHost: '0.0.0.0', quackPort: 9494, quackTls: false }, 'ui.example'))
      .toEqual({ host: 'ui.example', port: 9494, tls: false });
    expect(quackFor({ ...edge, quackEnabled: true, quackHost: 'q.example', quackPort: 9494, quackTls: true }, 'ui.example'))
      .toEqual({ host: 'q.example', port: 9494, tls: true });
  });
});
