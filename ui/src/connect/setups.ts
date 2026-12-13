import { TOKEN_PLACEHOLDER } from './quickConnect';
import type { ToolId } from './tools';

/** What a setup signs in with: a personal access token, or the user's own name and password. The
 *  password form serves a superuser on a pool page (FlightSQL refuses a superuser's token), where
 *  `superuser` adds the realm flag, and the DuckDB front door, which refuses tokens. */
export type Credential = { kind: 'token'; token: string } | { kind: 'password'; superuser: boolean };

/** The native DuckDB front door as clients reach it: never a wildcard host. */
export interface QuackEndpoint { host: string; port: number; tls: boolean }

/** `tlsVerify` false: the edge's certificate is not trusted (a dev self-signed one), so each SQL
 *  setup tells its tool to skip verification. `quack` is null while the front door is off. */
export interface SetupInput {
  origin: string;
  flightSqlUrl: string;
  tenant: string;
  pool: string;
  cred: Credential;
  tlsVerify: boolean;
  quack: QuackEndpoint | null;
}
export interface Snip { title: string; code: string }

const SAMPLE = 'SELECT n_name FROM nation ORDER BY n_name LIMIT 5';

/** What a password setup shows in place of the user's name and password. */
export const USER_PLACEHOLDER = '<user>';
export const PASSWORD_PLACEHOLDER = '<password>';

/** Hosts the DuckDB client reaches over plain HTTP by itself; any other plain-HTTP host needs
 *  `DISABLE_SSL`. */
const LOOPBACK = ['localhost', '127.0.0.1', '::1'];

/** `grpc+tls://host:port` as host and port; 31338 when the port is absent. */
export function hostPort(url: string): { host: string; port: string; tls: boolean } {
  const m = /:\/\/([^:/]+)(?::(\d+))?/.exec(url);
  return { host: m?.[1] ?? 'localhost', port: m?.[2] ?? '31338', tls: url.startsWith('grpc+tls://') };
}

/** The finished setup of `tool`, every value filled in but a password's placeholders. The MCP, dbt
 *  and CLI setups need a token and are never offered with a password (`setupToolsFor`): given one,
 *  they show the token placeholder. */
export function setupFor(tool: ToolId, s: SetupInput): Snip[] {
  const pw = s.cred.kind === 'password' ? s.cred : null;
  const token = s.cred.kind === 'token' ? s.cred.token : TOKEN_PLACEHOLDER;
  const su = pw != null && pw.superuser;
  const mcpUrl = `${s.origin}/mcp`;
  const bearer = `Authorization: Bearer ${token}`;
  const { host, port, tls } = hostPort(s.flightSqlUrl);
  switch (tool) {
    case 'claude-code':
      return [{ title: 'Run in a terminal', code: `claude mcp add --transport http qod ${mcpUrl} --header "${bearer}"` }];
    case 'cursor':
    case 'mcp':
      return [{
        title: tool === 'cursor' ? 'Add to ~/.cursor/mcp.json' : 'MCP server settings',
        code: JSON.stringify({ mcpServers: { qod: { url: mcpUrl, headers: { Authorization: `Bearer ${token}` } } } }, null, 2),
      }];
    case 'claude-desktop':
      return [{
        title: 'Add to claude_desktop_config.json',
        code: JSON.stringify({ mcpServers: { qod: { command: 'npx', args: ['-y', 'mcp-remote', mcpUrl, '--header', bearer] } } }, null, 2),
      }];
    case 'python':
      return [
        { title: 'Install', code: 'pip install adbc-driver-flightsql pyarrow' },
        {
          title: 'Connect and query',
          code: [
            'import adbc_driver_flightsql.dbapi as flight_sql',
            'from adbc_driver_flightsql import DatabaseOptions',
            '',
            'hdr = DatabaseOptions.RPC_CALL_HEADER_PREFIX.value',
            'conn = flight_sql.connect(',
            `    uri="${tls ? 'grpc+tls' : 'grpc'}://${host}:${port}",`,
            '    db_kwargs={',
            `        "username": "${pw ? USER_PLACEHOLDER : 'token'}",`,
            `        "password": "${pw ? PASSWORD_PLACEHOLDER : token}",`,
            `        hdr + "tenant": "${s.tenant}",`,
            `        hdr + "pool": "${s.pool}",`,
            ...(su ? ['        hdr + "superuser": "true",'] : []),
            ...(s.tlsVerify ? [] : ['        DatabaseOptions.TLS_SKIP_VERIFY.value: "true",']),
            '    },',
            ')',
            'cur = conn.cursor()',
            `cur.execute("${SAMPLE}")`,
            'print(cur.fetchall())',
          ].join('\n'),
        },
      ];
    case 'jdbc': {
      const login = pw ? `user=${USER_PLACEHOLDER}&password=${PASSWORD_PLACEHOLDER}` : `token=${token}`;
      return [
        {
          title: 'JDBC URL',
          code: `jdbc:arrow-flight-sql://${host}:${port}/?useEncryption=${tls}&${login}&tenant=${encodeURIComponent(s.tenant)}&pool=${encodeURIComponent(s.pool)}`
            + `${su ? '&superuser=true' : ''}${s.tlsVerify ? '' : '&disableCertificateVerification=true'}`,
        },
        {
          title: 'In DBeaver',
          code: (pw
            ? [
              '1. Database > New Database Connection, search "Flight", pick Arrow Flight SQL (not DuckDB)',
              `2. Connect by URL and paste the JDBC URL above, your user name and password in place of ${USER_PLACEHOLDER} and ${PASSWORD_PLACEHOLDER}`,
              `3. Test Connection, then run: ${SAMPLE}`,
            ]
            : [
              '1. Database > New Database Connection, search "Flight", pick Arrow Flight SQL (not DuckDB)',
              '2. Connect by URL and paste the JDBC URL above (leave user and password empty)',
              `   If DBeaver asks for credentials, use user "token" and the token as the password`,
              `3. Test Connection, then run: ${SAMPLE}`,
            ]).join('\n'),
        },
      ];
    }
    case 'odbc': {
      const login = pw ? `UID=${USER_PLACEHOLDER};PWD=${PASSWORD_PLACEHOLDER}` : `UID=token;PWD=${token}`;
      return [{
        title: 'Connection string',
        code: `Driver={Arrow Flight SQL ODBC Driver};Host=${host};Port=${port};UseEncryption=${tls ? 1 : 0}`
          + `;tenant=${s.tenant};pool=${s.pool}${su ? ';superuser=true' : ''};${login}`
          + (s.tlsVerify ? '' : ';DisableCertificateVerification=1'),
      }];
    }
    case 'duckdb': {
      const q = s.quack;
      if (q == null) return [];
      const at = `quack:${q.host}:${q.port}`;
      const plainRemote = !q.tls && !LOOPBACK.includes(q.host);
      const login = `tenant=${encodeURIComponent(s.tenant)}&pool=${encodeURIComponent(s.pool)}${su ? '&superuser=true' : ''}`
        + `&user=${USER_PLACEHOLDER}&password=${PASSWORD_PLACEHOLDER}`;
      return [
        { title: 'Attach', code: `ATTACH '${at}' AS qod (TYPE quack, TOKEN '${login}'${plainRemote ? ', DISABLE_SSL true' : ''});` },
        {
          title: 'One query',
          code: `SELECT * FROM quack_query('${at}', '${SAMPLE}', token := '${login}'${plainRemote ? ', disable_ssl := true' : ''});`,
        },
      ];
    }
    case 'dbt':
      return [
        { title: 'Install', code: 'pip install dbt-qod' },
        {
          title: '~/.dbt/profiles.yml',
          code: [
            'qod:',
            '  target: dev',
            '  outputs:',
            '    dev:',
            '      type: qod',
            `      host: ${host}`,
            `      port: ${port}`,
            `      tenant: ${s.tenant}`,
            `      pool: ${s.pool}`,
            '      username: token',
            `      password: ${token}`,
            `      use_tls: ${tls}`,
            ...(s.tlsVerify ? [] : ['      tls_skip_verify: true']),
            '      schema: main',
          ].join('\n'),
        },
        { title: 'Check it', code: `dbt debug && dbt show --inline "${SAMPLE}"` },
      ];
    case 'cli':
      return [{
        title: 'Run in a terminal',
        code: [
          `export QOD_MANAGER_URL=${s.origin}`,
          // Always set: the CLI's own default is not to verify.
          `export QOD_HOST=${host} QOD_PORT=${port} QOD_TLS=${tls} QOD_TLS_VERIFY=${s.tlsVerify}`,
          `export QOD_TOKEN=${token}`,
          'export QOD_USER=token QOD_PASSWORD="$QOD_TOKEN"',
          `uvx qod sql --tenant ${s.tenant} --pool ${s.pool} "${SAMPLE}"`,
        ].join('\n'),
      }];
  }
}
