import { useEffect, useState } from 'react';
import { api } from '../api/client';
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
  const { tenant, role, manageableTenants, clientConfig } = useAuth();
  const t = tenant ?? manageableTenants[0] ?? '';
  const qc = useQuickConnect({ tenant: t, admin: role?.toLowerCase() === 'admin' });
  // Whether the caller's tenant turned OAuth sign-in off (whoami's mcpOAuth), read once: display
  // only, the authorization endpoint decides. Null while unknown.
  const [tenantAllows, setTenantAllows] = useState<boolean | null>(null);
  const issuer = clientConfig?.mcpOAuthIssuer ?? null;
  useEffect(() => {
    if (!issuer) return;
    api.whoami().then(w => setTenantAllows(w.mcpOAuth ?? null)).catch(() => setTenantAllows(null));
  }, [issuer]);

  return (
    <>
      <h2>Quick Connect</h2>
      {issuer && t && <ChatConnectorPanel issuer={issuer} tenant={t} tenantAllows={tenantAllows} />}
      {qc.loadErr && <div className="login-err">{qc.loadErr}</div>}
      {qc.card == null ? <div className="loading">Loading databases...</div> : (
        <ConnectCard {...qc.card} tenant={t} origin={window.location.origin} clientConfig={clientConfig} />
      )}
    </>
  );
}
