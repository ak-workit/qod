import type { ToolId } from './tools';

/** Whether ChatGPT's connector was tested live against QoD (spec Q25): until then no page names it. */
export const CHATGPT_CONNECTOR_VERIFIED = false;

/** The tenant ids a tenant URL can name: the manager's `McpResource` serves `/mcp/t/<id>` only for
  * these, and the bare URL's tenant page refuses the others too. */
const TENANT_URL_ID = /^[a-z0-9][a-z0-9_-]{0,127}$/;

/** The URL a chat client adds to sign in to MCP with OAuth: `<issuer>/mcp/t/<tenant id>`. Null for a
  * tenant id the manager serves no tenant URL for (an older id outside `[a-z0-9][a-z0-9_-]{0,127}`):
  * such a tenant's users cannot sign in with OAuth and connect with a personal access token, which
  * bare `/mcp` still takes. */
export function connectorUrl(issuer: string, tenant: string): string | null {
  if (!TENANT_URL_ID.test(tenant)) return null;
  return `${issuer.replace(/\/+$/, '')}/mcp/t/${tenant}`;
}

/** How one chat client adds the connector URL: a command to copy, if any, then what to do. */
export interface ConnectorSteps { client: string; command?: string; lines: string[] }

export function chatConnectorSteps(url: string): ConnectorSteps[] {
  const steps: ConnectorSteps[] = [
    {
      client: 'Claude',
      lines: [
        'Open Settings, then Connectors.',
        'Choose Add custom connector, paste the URL and add it.',
        'Sign in to QoD when Claude asks, and approve the access.',
      ],
    },
    {
      client: 'Claude Code',
      command: `claude mcp add --transport http qod ${url}`,
      lines: ['Then run /mcp in Claude Code, choose qod and sign in.'],
    },
  ];
  if (CHATGPT_CONNECTOR_VERIFIED) {
    steps.push({ client: 'ChatGPT', lines: ['Open Settings, then Connectors, and add a custom connector with the URL.'] });
  }
  return steps;
}

/** The MCP setups whose clients sign in with OAuth (Cursor's sign-in is not tested yet). */
const OAUTH_TOOLS: ReadonlySet<ToolId> = new Set(['claude-code', 'claude-desktop', 'mcp']);

/** The note a token-based MCP setup carries when the tenant URL needs no token. None for a
  * superuser, who has no tenant URL (superusers keep personal access tokens, Q2), none when
  * the tenant turned OAuth sign-in off (`allowed` false, whoami's `mcpOAuth`): that URL would
  * refuse them, and none for a tenant whose id has no tenant URL (`connectorUrl` null).
  * `allowed` null or undefined (whoami named no answer) keeps the note. */
export function oauthMcpNote(
  tool: ToolId, issuer: string | null | undefined, tenant: string, superuser: boolean,
  allowed: boolean | null | undefined,
): string | null {
  if (!issuer || !tenant || superuser || allowed === false || !OAUTH_TOOLS.has(tool)) return null;
  const url = connectorUrl(issuer, tenant);
  return url == null ? null : `Clients that sign in with OAuth need no token: add ${url} instead.`;
}
