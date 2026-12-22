import { useState } from 'react';
import { api, errorMessage } from '../api/client';
import { optOutConfirmText } from '../api/connectedApps';
import type { TenantResponse } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { connectorUrl } from '../connect/chatConnector';

/** The tenant's state, without controls (the tests render it). */
export function McpOAuthSummary({ tenant, issuer }: { tenant: TenantResponse; issuer: string | null | undefined }) {
  const allowed = tenant.mcpOAuth !== false;
  const url = issuer ? connectorUrl(issuer, tenant.id) : null;
  return (
    <table>
      <tbody>
        <tr>
          <th style={{ textAlign: 'left', width: 160 }}>OAuth sign-in</th>
          <td>
            {!issuer
              ? <span className="subtle">Off on this manager (QOD_MCP_OAUTH_ENABLED)</span>
              : allowed ? 'Allowed' : <span className="subtle">Off for this tenant</span>}
          </td>
        </tr>
        {issuer && allowed && (
          <tr>
            <th style={{ textAlign: 'left' }}>Connector URL</th>
            <td>
              {url != null
                ? <code>{url}</code>
                : <span className="subtle">None: this tenant's id cannot appear in an MCP URL, so its users connect with a personal access token</span>}
            </td>
          </tr>
        )}
      </tbody>
    </table>
  );
}

/** Whether this tenant's users may connect chat clients to MCP with OAuth (issue #496, Q17), on the
  * access control page. Turning it off signs every connected client out and ends its statements;
  * turning it back on restores none. Personal access tokens are not affected. Shown whatever the
  * manager's switch says, so a tenant can opt out before the manager offers it. */
export function McpOAuthSection({ tenant, onSaved }: { tenant: TenantResponse; onSaved: () => void }) {
  const { clientConfig, refreshMcpOAuth } = useAuth();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const issuer = clientConfig?.mcpOAuthIssuer;
  const allowed = tenant.mcpOAuth !== false;

  async function toggle() {
    if (allowed && !window.confirm(optOutConfirmText(tenant.displayName || tenant.id))) return;
    setBusy(true);
    setError(null);
    try {
      await api.setTenantMcpOAuth(tenant.id, !allowed);
      onSaved();
      // The caller's own tenant may have changed: the MCP setups' note follows it.
      void refreshMcpOAuth();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem' }}>
        <div className="card-title" style={{ margin: 0 }}>Chat clients</div>
        <button type="button" disabled={busy} onClick={() => { void toggle(); }}>
          {allowed ? 'Turn off' : 'Turn on'}
        </button>
      </div>
      <p className="subtle">
        Lets this tenant's users connect chat clients such as Claude to MCP by signing in, with no
        token to copy. Each user approves each client; Profile &gt; Access tokens lists them.
      </p>
      {error && <div className="login-err">Error: {error}</div>}
      <McpOAuthSummary tenant={tenant} issuer={issuer} />
    </div>
  );
}
