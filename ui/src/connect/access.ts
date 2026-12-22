import type { ClientConfigResponse, PatScope, ProfilePool } from '../api/types';
import type { Credential, QuackEndpoint } from './setups';
import { isMcp, TOOLS, type ToolId } from './tools';

/** The client settings the setups read: the FlightSQL edge, the DuckDB front door and the MCP
 *  OAuth issuer (the MCP setups' note). */
export type ConnectConfig = Pick<
  ClientConfigResponse,
  'flightSqlHost' | 'flightSqlPort' | 'flightSqlTls' | 'quackEnabled' | 'quackHost' | 'quackPort' | 'quackTls'
  | 'mcpOAuthIssuer'
>;

/** The setups a password signs: the FlightSQL ones and DuckDB. */
const PASSWORD_TOOLS: ToolId[] = ['python', 'jdbc', 'odbc', 'duckdb'];

/** The tools whose setup a viewer sees. With a token: a tenant user all of them; a superuser only
 *  the MCP ones (FlightSQL refuses a tenant-less owner's tokens, /mcp admits them). With a
 *  password: the FlightSQL tools and DuckDB. Staff none either way, and DuckDB only while the front
 *  door is on (`quackOn`). */
export function setupToolsFor(
  who: { superuser: boolean; staff: boolean },
  mode: Credential['kind'],
  quackOn: boolean,
): ToolId[] {
  if (who.staff) return [];
  const ids = TOOLS.map(t => t.id).filter(id => quackOn || id !== 'duckdb');
  if (mode === 'password') return ids.filter(id => PASSWORD_TOOLS.includes(id));
  return who.superuser ? ids.filter(isMcp) : ids;
}

/** The pool names a new token may use for the SQL setups. */
export function poolChoices(pools: ProfilePool[], scope: Pick<PatScope, 'pools' | 'databases'> | null | undefined): string[] {
  if (scope?.pools != null) return scope.pools;
  const dbs = scope?.databases;
  return pools.filter(p => dbs == null || dbs.includes(p.tenantDb)).map(p => p.pool);
}

/** Bind addresses that name no host a client can reach. */
const WILDCARDS = ['', '0.0.0.0', '::', '0:0:0:0:0:0:0:0'];

/** `host`, or the page's host when it is absent or a wildcard bind address. */
export function reachableHost(host: string | undefined, pageHost: string): string {
  return host == null || WILDCARDS.includes(host) ? pageHost : host;
}

/** `grpc[+tls]://host:port` of the FlightSQL edge; an empty or wildcard host means the page's host. */
export function flightSqlUrlFor(
  cfg: Pick<ClientConfigResponse, 'flightSqlHost' | 'flightSqlPort' | 'flightSqlTls'>,
  pageHost: string,
): string {
  return `${cfg.flightSqlTls ? 'grpc+tls' : 'grpc'}://${reachableHost(cfg.flightSqlHost, pageHost)}:${cfg.flightSqlPort}`;
}

/** The DuckDB front door as clients reach it, or null while it is off (disabled, or no port). */
export function quackFor(cfg: ConnectConfig, pageHost: string): QuackEndpoint | null {
  return cfg.quackEnabled && cfg.quackPort
    ? { host: reachableHost(cfg.quackHost, pageHost), port: cfg.quackPort, tls: cfg.quackTls === true }
    : null;
}
