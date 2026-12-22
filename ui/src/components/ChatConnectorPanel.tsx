import { chatConnectorSteps, connectorUrl } from '../connect/chatConnector';
import CopyButton from './CopyButton';

/** Quick Connect's first card when the manager offers OAuth sign-in to chat clients (Q36): the
  * tenant's MCP URL, which needs no token, and the steps for each client. */
export default function ChatConnectorPanel({ issuer, tenant, tenantAllows }: {
  issuer: string;
  tenant: string;
  /** False when the tenant turned OAuth sign-in off; null when unknown (an older manager). */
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
