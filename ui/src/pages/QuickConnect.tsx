import { useEffect } from 'react';
import { useAuth } from '../auth/AuthContext';
import ChatConnectorPanel from '../components/ChatConnectorPanel';
import ConnectCard from '../components/ConnectCard';
import { useQuickConnect } from '../connect/useQuickConnect';

/** Quick Connect (`/connect`): a tenant member's fastest way to start querying. One database, one
 *  of its pools, one of the caller's personal access tokens or a new one, the setup of any tool.
 *  While the manager offers OAuth sign-in to chat clients, the tenant's MCP URL comes first: it
 *  needs no token. Quick Connect serves tenant admins and tenant users only (a superuser lands on
 *  the dashboard), so `t` is the caller's tenant. */
export default function QuickConnect() {
  const { tenant, role, manageableTenants, clientConfig, mcpOAuth, refreshMcpOAuth } = useAuth();
  const t = tenant ?? manageableTenants[0] ?? '';
  const qc = useQuickConnect({ tenant: t, admin: role?.toLowerCase() === 'admin' });
  const issuer = clientConfig?.mcpOAuthIssuer ?? null;
  // Whether the caller's tenant turned OAuth sign-in off (whoami's mcpOAuth) is known from the
  // sign-in; each visit reads it again, so a change made since shows. Display only: the
  // authorization endpoint decides.
  useEffect(() => {
    if (issuer) void refreshMcpOAuth();
  }, [issuer]);

  return (
    <>
      <h2>Quick Connect</h2>
      {issuer && t && <ChatConnectorPanel issuer={issuer} tenant={t} tenantAllows={mcpOAuth} />}
      {qc.loadErr && <div className="login-err">{qc.loadErr}</div>}
      {qc.card == null ? <div className="loading">Loading databases...</div> : (
        <ConnectCard {...qc.card} tenant={t} origin={window.location.origin} clientConfig={clientConfig}
          mcpOAuth={mcpOAuth} />
      )}
    </>
  );
}
