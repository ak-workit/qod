import { useCallback, useEffect, useState } from 'react';
import { api, errorMessage } from '../api/client';
import { accessWords, appLabel, grantState, showConnectedApps } from '../api/connectedApps';
import type { OAuthGrantEntry } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { DeleteIcon } from './Icons';
import { shortTs } from './StatementTable';

/** The grants rows, without state (the tests render it). */
export function ConnectedAppsTable({ grants, who, onRevoke }: {
  grants: OAuthGrantEntry[];
  who: 'mine' | 'user';
  onRevoke: (g: OAuthGrantEntry) => void;
}) {
  if (grants.length === 0) {
    return (
      <p className="subtle">
        {who === 'mine'
          ? 'No chat client is connected. Quick Connect shows how to add one.'
          : 'No chat client is connected for this user.'}
      </p>
    );
  }
  return (
    <table>
      <thead>
        <tr>
          <th style={{ textAlign: 'left' }}>Client</th>
          <th style={{ textAlign: 'left' }}>Access</th>
          <th style={{ textAlign: 'left' }}>Connected</th>
          <th style={{ textAlign: 'left' }}>Last used</th>
          <th style={{ textAlign: 'left' }}>State</th>
          <th />
        </tr>
      </thead>
      <tbody>
        {grants.map(g => (
          <tr key={g.id}>
            <td title={g.clientId}>{appLabel(g)}</td>
            <td>{accessWords(g.access)}</td>
            <td className="subtle">{shortTs(g.createdAt)}</td>
            <td className="subtle">{g.lastUsedAt ? shortTs(g.lastUsedAt) : 'never'}</td>
            <td className={g.live ? '' : 'subtle'}>{grantState(g)}</td>
            <td>
              {g.live && (
                <button className="icon-btn" title="Revoke" aria-label={`Revoke ${appLabel(g)}`} onClick={() => onRevoke(g)}>
                  <DeleteIcon />
                </button>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** The card's body: the error, if any, then the list, or "Loading..." while the first read is out
  * (none once it failed: the error says why there is no list). */
export function ConnectedAppsBody({ rows, error, who, onRevoke }: {
  rows: OAuthGrantEntry[] | null;
  error: string | null;
  who: 'mine' | 'user';
  onRevoke: (g: OAuthGrantEntry) => void;
}) {
  return (
    <>
      {error && <div className="login-err">Error: {error}</div>}
      {rows === null
        ? (!error && <div className="loading">Loading...</div>)
        : <ConnectedAppsTable grants={rows} who={who} onRevoke={onRevoke} />}
    </>
  );
}

/** A revoke, then the list read again whether it worked or not, so a grant revoked elsewhere (whose
  * revoke answers 404) no longer reads active. A failed revoke's error is set after that read
  * (which clears the error when it succeeds), so it stays shown. */
export async function revokeAndReload(
  revoke: () => Promise<unknown>,
  reload: () => Promise<void>,
  setError: (e: string | null) => void,
): Promise<void> {
  try {
    await revoke();
    await reload();
  } catch (e) {
    const why = errorMessage(e);
    await reload();
    setError(why);
  }
}

/** Chat clients connected to MCP with OAuth (issue #496): the caller's own (Profile > Access
  * tokens) or one user's as an admin sees them (the Users table). Revoking signs the client out at
  * once and ends its running statements. Shown while the manager offers OAuth sign-in, and while any
  * grant remains to list; with OAuth off it shows nothing until the list says there is one. */
export default function ConnectedAppsCard(props: { mode: 'mine' } | { mode: 'user'; userId: string }) {
  const { clientConfig } = useAuth();
  const [rows, setRows] = useState<OAuthGrantEntry[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const userId = props.mode === 'user' ? props.userId : null;

  const reload = useCallback(async () => {
    try {
      const r = userId === null ? await api.listMyApps() : await api.listUserApps(userId);
      setRows(r.grants);
      setError(null);
    } catch (e) {
      setError(errorMessage(e));
    }
  }, [userId]);

  useEffect(() => { void reload(); }, [reload]);

  async function revoke(g: OAuthGrantEntry) {
    const whose = userId === null ? 'your' : "this user's";
    if (!window.confirm(`Revoke ${whose} grant to ${appLabel(g)}? It is signed out at once and its running statements end.`)) return;
    await revokeAndReload(
      () => (userId === null ? api.revokeMyApp(g.id) : api.revokeUserApp(g.id)),
      reload,
      setError,
    );
  }

  if (!error && !showConnectedApps(clientConfig?.mcpOAuthIssuer, rows ?? [])) return null;
  return (
    <div className="card" style={{ marginTop: 8 }}>
      <div className="card-title">Connected apps</div>
      {userId === null && (
        <p className="subtle">Chat clients you signed in to MCP with. They act as you, at the access you gave them.</p>
      )}
      <ConnectedAppsBody rows={rows} error={error} who={userId === null ? 'mine' : 'user'} onRevoke={g => { void revoke(g); }} />
    </div>
  );
}
