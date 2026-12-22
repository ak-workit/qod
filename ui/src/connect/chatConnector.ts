import type { ToolId } from './tools';

/** Whether ChatGPT's connector was tested live against QoD (spec Q25): until then no page names it. */
export const CHATGPT_CONNECTOR_VERIFIED = false;

/** The URL a chat client adds to sign in to MCP with OAuth: `<issuer>/mcp/t/<tenant id>`. */
export function connectorUrl(issuer: string, tenant: string): string {
  return `${issuer.replace(/\/+$/, '')}/mcp/t/${encodeURIComponent(tenant)}`;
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
  * superuser, who has no tenant URL (superusers keep personal access tokens, Q2), and none when
  * the tenant turned OAuth sign-in off (`allowed` false, whoami's `mcpOAuth`): that URL would
  * refuse them. `allowed` null or undefined (whoami named no answer) keeps the note. */
export function oauthMcpNote(
  tool: ToolId, issuer: string | null | undefined, tenant: string, superuser: boolean,
  allowed: boolean | null | undefined,
): string | null {
  if (!issuer || !tenant || superuser || allowed === false || !OAUTH_TOOLS.has(tool)) return null;
  return `Clients that sign in with OAuth need no token: add ${connectorUrl(issuer, tenant)} instead.`;
}
