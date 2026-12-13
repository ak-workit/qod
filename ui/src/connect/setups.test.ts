import { describe, expect, it } from 'vitest';
import { setupFor, type SetupInput } from './setups';

const input: SetupInput = {
  origin: 'https://qod.example',
  flightSqlUrl: 'grpc+tls://qod.example:31338',
  tenant: 'acme',
  pool: 'default',
  cred: { kind: 'token', token: 'qod_pat_TEST' },
  tlsVerify: true,
  quack: null,
};
const textOf = (tool: Parameters<typeof setupFor>[0], s: SetupInput) => setupFor(tool, s).map(x => x.code).join('\n');

describe('setupFor', () => {
  const all = (tool: Parameters<typeof setupFor>[0]) => textOf(tool, input);
  it('fills every value in, leaving no placeholder', () => {
    for (const tool of ['claude-code', 'claude-desktop', 'cursor', 'mcp', 'python', 'jdbc', 'odbc', 'dbt', 'cli'] as const) {
      const text = all(tool);
      expect(text, tool).toContain('qod_pat_TEST');
      expect(text, tool).not.toMatch(/<[a-z]+>/);
    }
  });
  it('points MCP clients at /mcp with the bearer header', () => {
    expect(all('claude-code')).toContain(
      'claude mcp add --transport http qod https://qod.example/mcp --header "Authorization: Bearer qod_pat_TEST"',
    );
    expect(all('cursor')).toContain('"url": "https://qod.example/mcp"');
    expect(all('claude-desktop')).toContain('mcp-remote');
  });
  it('connects SQL tools to the FlightSQL edge with tenant and pool', () => {
    expect(all('jdbc')).toContain(
      'jdbc:arrow-flight-sql://qod.example:31338/?useEncryption=true&token=qod_pat_TEST&tenant=acme&pool=default',
    );
    expect(all('python')).toContain('"username": "token"');
    expect(all('dbt')).toContain('username: token');
    expect(all('cli')).toContain('export QOD_TOKEN=qod_pat_TEST');
  });
  it('gives the CLI its real settings', () => {
    const cli = all('cli');
    expect(cli).toContain('export QOD_MANAGER_URL=https://qod.example');
    expect(cli).toContain('QOD_HOST=qod.example QOD_PORT=31338 QOD_TLS=true');
    expect(cli).toContain('export QOD_USER=token QOD_PASSWORD="$QOD_TOKEN"');
    expect(cli).toContain('--tenant acme --pool default');
  });
  it('follows the configured edge for TLS', () => {
    const plain = { ...input, flightSqlUrl: 'grpc://localhost:31338' };
    expect(textOf('jdbc', plain)).toContain('useEncryption=false');
    expect(textOf('dbt', plain)).toContain('use_tls: false');
    expect(textOf('python', plain)).toContain('uri="grpc://localhost:31338"');
    expect(textOf('cli', plain)).toContain('QOD_TLS=false');
  });
  it('verifies the edge certificate by default', () => {
    expect(all('jdbc')).not.toContain('disableCertificateVerification');
    expect(all('python')).not.toContain('TLS_SKIP_VERIFY');
    expect(all('dbt')).not.toContain('tls_skip_verify');
    // The CLI's own default is not to verify, so it is told to.
    expect(all('cli')).toContain('QOD_TLS=true QOD_TLS_VERIFY=true');
  });
  it('skips certificate verification when the deployment says so', () => {
    const skip = { ...input, tlsVerify: false };
    expect(textOf('jdbc', skip)).toContain(
      'jdbc:arrow-flight-sql://qod.example:31338/?useEncryption=true&token=qod_pat_TEST&tenant=acme&pool=default&disableCertificateVerification=true',
    );
    expect(textOf('python', skip)).toContain('DatabaseOptions.TLS_SKIP_VERIFY.value: "true",');
    expect(textOf('dbt', skip)).toContain('      tls_skip_verify: true');
    expect(textOf('cli', skip)).toContain('QOD_TLS=true QOD_TLS_VERIFY=false');
  });
  it('ends each setup with a query on the sample data', () => {
    for (const tool of ['python', 'jdbc', 'dbt', 'cli'] as const) {
      expect(all(tool), tool).toContain('nation');
    }
  });
});

describe('ODBC', () => {
  it('signs in with the token as the password of the user token', () => {
    expect(textOf('odbc', input)).toBe(
      'Driver={Arrow Flight SQL ODBC Driver};Host=qod.example;Port=31338;UseEncryption=1;tenant=acme;pool=default;UID=token;PWD=qod_pat_TEST',
    );
  });
  it('skips certificate verification when asked, and follows a plain edge', () => {
    expect(textOf('odbc', { ...input, tlsVerify: false })).toMatch(/;DisableCertificateVerification=1$/);
    expect(textOf('odbc', { ...input, flightSqlUrl: 'grpc://localhost:31338' }))
      .toContain('Host=localhost;Port=31338;UseEncryption=0;');
  });
});

describe('a password', () => {
  const pw = (superuser: boolean): SetupInput => ({ ...input, cred: { kind: 'password', superuser } });
  it('fills the FlightSQL setups with placeholders and the superuser flag', () => {
    expect(textOf('jdbc', pw(true))).toContain(
      'jdbc:arrow-flight-sql://qod.example:31338/?useEncryption=true&user=<user>&password=<password>&tenant=acme&pool=default&superuser=true',
    );
    expect(textOf('odbc', pw(true))).toContain(';tenant=acme;pool=default;superuser=true;UID=<user>;PWD=<password>');
    const py = textOf('python', pw(true));
    expect(py).toContain('"username": "<user>",');
    expect(py).toContain('"password": "<password>",');
    expect(py).toContain('hdr + "superuser": "true",');
  });
  it('leaves the superuser flag out for anyone else', () => {
    for (const tool of ['jdbc', 'odbc', 'python'] as const) {
      expect(textOf(tool, pw(false)), tool).not.toContain('superuser');
    }
  });
  it('never shows a token', () => {
    for (const tool of ['jdbc', 'odbc', 'python'] as const) {
      expect(textOf(tool, pw(true)), tool).not.toContain('qod_pat');
      expect(textOf(tool, pw(true)), tool).not.toMatch(/\btoken\b/);
    }
  });
});

describe('DuckDB', () => {
  const quack = (host: string, tls: boolean): SetupInput => ({ ...input, quack: { host, port: 9494, tls } });
  it('offers nothing while the front door is off', () => {
    expect(setupFor('duckdb', input)).toEqual([]);
  });
  it('attaches and queries with the user name and password, never the token', () => {
    const [attach, one] = setupFor('duckdb', quack('localhost', false));
    expect(attach).toEqual({
      title: 'Attach',
      code: "ATTACH 'quack:localhost:9494' AS qod (TYPE quack, TOKEN 'tenant=acme&pool=default&user=<user>&password=<password>');",
    });
    expect(one).toEqual({
      title: 'One query',
      code: "SELECT * FROM quack_query('quack:localhost:9494', 'SELECT n_name FROM nation ORDER BY n_name LIMIT 5', token := 'tenant=acme&pool=default&user=<user>&password=<password>');",
    });
  });
  it('turns TLS off for a plain-HTTP front door on a remote host only', () => {
    expect(textOf('duckdb', quack('qod.example', false))).toContain(', DISABLE_SSL true);');
    expect(textOf('duckdb', quack('qod.example', false))).toContain(', disable_ssl := true);');
    expect(textOf('duckdb', quack('qod.example', true))).not.toMatch(/disable_ssl/i);
    expect(textOf('duckdb', quack('127.0.0.1', false))).not.toMatch(/disable_ssl/i);
  });
  it('adds the superuser flag for a superuser password', () => {
    expect(textOf('duckdb', { ...quack('localhost', false), cred: { kind: 'password', superuser: true } }))
      .toContain("TOKEN 'tenant=acme&pool=default&superuser=true&user=<user>&password=<password>'");
  });
});

describe('names', () => {
  it('URL-encodes tenant and pool where the server URL-decodes them', () => {
    const odd: SetupInput = { ...input, pool: 'my pool/1', quack: { host: 'localhost', port: 9494, tls: false } };
    expect(textOf('jdbc', odd)).toContain('&tenant=acme&pool=my%20pool%2F1');
    expect(textOf('duckdb', odd)).toContain("TOKEN 'tenant=acme&pool=my%20pool%2F1&user=");
    expect(textOf('odbc', odd)).toContain(';pool=my pool/1;');
  });
});
