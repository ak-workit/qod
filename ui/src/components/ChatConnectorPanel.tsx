import { chatConnectorSteps, connectorUrl } from '../connect/chatConnector';
import CopyButton from './CopyButton';

/** Quick Connect's first card when the manager offers OAuth sign-in to chat clients (Q36): the
  * tenant's MCP URL, which needs no token, and the steps for each client. */
export default function ChatConnectorPanel({ issuer, tenant, tenantAllows }: {
  issuer: string;
  tenant: string;
  /** Whoami's `mcpOAuth`: false when the tenant turned OAuth sign-in off; null when whoami named no
   *  answer (an older manager, or one that could not read the tenant's choice), which shows the URL:
   *  the authorization endpoint decides. */
  tenantAllows: boolean | null;
}) {
  if (tenantAllows === false) {
    return (
      <div className="card quick-connect">
        <div className="card-title">Connect a chat client</div>
        <p className="subtle">Your tenant turned off OAuth sign-in for chat clients. Use a token below, or ask an admin.</p>
      </div>
    );
  }
  const url = connectorUrl(issuer, tenant);
  if (url == null) {
    return (
      <div className="card quick-connect">
        <div className="card-title">Connect a chat client</div>
        <p className="subtle">
          Your tenant has no MCP URL of its own, so chat clients cannot sign in with OAuth. Use a token
          below: personal access tokens work on /mcp.
        </p>
      </div>
    );
  }
  return (
    <div className="card quick-connect">
      <div className="card-title">Connect a chat client</div>
      <p className="subtle">Add it as a custom connector: no token needed.</p>
      <div className="quick-connect-row">
        <code>{url}</code> <CopyButton text={url} label="Copy the URL" />
      </div>
      {chatConnectorSteps(url).map(s => (
        <div key={s.client} className="quick-connect-row">
          <strong>{s.client}</strong>
          {s.command && <div><code>{s.command}</code> <CopyButton text={s.command} label="Copy the command" /></div>}
          <ol>{s.lines.map(l => <li key={l}>{l}</li>)}</ol>
        </div>
      ))}
    </div>
  );
}
