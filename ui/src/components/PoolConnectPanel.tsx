import { Link } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';
import type { ConnectConfig } from '../connect/access';
import { TOKEN_PLACEHOLDER } from '../connect/quickConnect';
import type { Credential } from '../connect/setups';
import { profileSectionPath } from '../pages/profileSections';
import ConnectTabs from './ConnectTabs';

interface Props { tenant: string; tenantDb: string; pool: string }

/** A pool page's Connections card, for the signed-in viewer. */
export default function PoolConnectPanel(p: Props) {
  const { superuser, clientConfig, mcpOAuth } = useAuth();
  return <PoolConnectCard {...p} origin={window.location.origin} superuser={superuser} clientConfig={clientConfig}
    mcpOAuth={mcpOAuth} />;
}

/** How to connect a tool to one pool: its setups, and nothing created on the page. A tenant admin's
 *  carry the token placeholder, to replace with one of their access tokens; a superuser's take a
 *  user name and password, as FlightSQL refuses a superuser's token. */
export function PoolConnectCard({ tenant, tenantDb, pool, origin, superuser, clientConfig, mcpOAuth }: Props & {
  origin: string;
  superuser: boolean;
  clientConfig: ConnectConfig | null;
  /** Whether the viewer's tenant lets chat clients sign in with OAuth (whoami's `mcpOAuth`). */
  mcpOAuth: boolean | null;
}) {
  const cred: Credential = superuser
    ? { kind: 'password', superuser: true }
    : { kind: 'token', token: TOKEN_PLACEHOLDER };
  return (
    <div className="card quick-connect">
      <div className="card-title">Connect a tool</div>
      <p className="subtle">
        {superuser
          ? 'Copy the setup of your tool and sign in with your user name and password.'
          : <>Copy the setup of your tool, then replace <code>{TOKEN_PLACEHOLDER}</code> with one of your access tokens.</>}
      </p>
      <div className="cred-grid">
        <label>Database<input type="text" value={tenantDb} readOnly /></label>
        <label>Pool<input type="text" value={pool} readOnly /></label>
      </div>
      <div className="quick-connect-row">
        <ConnectTabs cred={cred} tenant={tenant} origin={origin}
          pools={[]} scope={{ databases: [tenantDb], pools: [pool] }} pool={pool}
          clientConfig={clientConfig} who={{ superuser, staff: false }} mcpOAuth={mcpOAuth} />
      </div>
      {!superuser && (
        <p className="quick-connect-row"><Link to={profileSectionPath('tokens')}>Manage access tokens</Link></p>
      )}
    </div>
  );
}
