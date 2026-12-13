import { useAuth } from '../auth/AuthContext';
import ConnectCard from '../components/ConnectCard';
import { useQuickConnect } from '../connect/useQuickConnect';

/** Quick Connect (`/connect`): a tenant member's fastest way to start querying. One database, one
 *  of its pools, one of the caller's personal access tokens or a new one, the setup of any tool. */
export default function QuickConnect() {
  const { tenant, role, manageableTenants, clientConfig } = useAuth();
  const t = tenant ?? manageableTenants[0] ?? '';
  const qc = useQuickConnect({ tenant: t, admin: role?.toLowerCase() === 'admin' });

  return (
    <>
      <h2>Quick Connect</h2>
      {qc.loadErr && <div className="login-err">{qc.loadErr}</div>}
      {qc.card == null ? <div className="loading">Loading databases...</div> : (
        <ConnectCard {...qc.card} tenant={t} origin={window.location.origin} clientConfig={clientConfig} />
      )}
    </>
  );
}
