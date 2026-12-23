import { useCallback, useEffect, useState } from 'react';
import { api, errorMessage } from '../api/client';
import type { PatEntry } from '../api/types';
import { patActions, patStatus } from '../auth/patLifetime';
import { revokeAndReload } from './ConnectedAppsCard';
import { DeleteIcon } from './Icons';
import { scopeSummary } from './PatSection';
import { shortTs } from './StatementTable';

/** The token rows, without state (the tests render it). */
export function UserPatsTable({ tokens, onRevoke }: {
  tokens: PatEntry[];
  onRevoke: (p: PatEntry) => void;
}) {
  if (tokens.length === 0) {
    return <p className="subtle">This user has no personal access token.</p>;
  }
  const now = new Date();
  return (
    <table>
      <thead>
        <tr>
          <th style={{ textAlign: 'left' }}>Name</th>
          <th style={{ textAlign: 'left' }}>Scope</th>
          <th style={{ textAlign: 'left' }}>Created</th>
          <th style={{ textAlign: 'left' }}>Expires</th>
          <th style={{ textAlign: 'left' }}>Last used</th>
          <th style={{ textAlign: 'left' }}>State</th>
          <th />
        </tr>
      </thead>
      <tbody>
        {tokens.map(p => {
          const status = patStatus(p, now);
          return (
            <tr key={p.id}>
              <td title={p.id}>{p.name}</td>
              <td className="subtle">{scopeSummary(p.scope)}</td>
              <td className="subtle">{shortTs(p.createdAt)}</td>
              <td className="subtle">{p.expiresAt ? shortTs(p.expiresAt) : 'never'}</td>
              <td className="subtle">{p.lastUsedAt ? shortTs(p.lastUsedAt) : 'never'}</td>
              <td className={status === 'active' ? '' : 'subtle'}>{status}</td>
              <td>
                {patActions(p, now).includes('revoke') && (
                  <button className="icon-btn" title="Revoke" aria-label={`Revoke ${p.name}`} onClick={() => onRevoke(p)}>
                    <DeleteIcon />
                  </button>
                )}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

/** The card's body: the error, if any, then the list, or "Loading..." while the first read is out. */
export function UserPatsBody({ rows, error, onRevoke }: {
  rows: PatEntry[] | null;
  error: string | null;
  onRevoke: (p: PatEntry) => void;
}) {
  return (
    <>
      {error && <div className="login-err">Error: {error}</div>}
      {rows === null
        ? (!error && <div className="loading">Loading...</div>)
        : <UserPatsTable tokens={rows} onRevoke={onRevoke} />}
    </>
  );
}

/** One user's personal access tokens as an admin sees them (the Users table): list and revoke.
 * A token value is never sent. */
export default function UserPatsCard({ userId }: { userId: string }) {
  const [rows, setRows] = useState<PatEntry[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const reload = useCallback(async () => {
    try {
      setRows((await api.listUserPats(userId)).tokens);
      setError(null);
    } catch (e) {
      setError(errorMessage(e));
    }
  }, [userId]);

  useEffect(() => { void reload(); }, [reload]);

  async function revoke(p: PatEntry) {
    if (!window.confirm(`Revoke this user's token "${p.name}"? It and the tokens made from it stop working at once and their running statements end.`)) return;
    await revokeAndReload(() => api.revokeUserPat(userId, p.id), reload, setError);
  }

  return (
    <div className="card" style={{ marginTop: 8 }}>
      <div className="card-title">Personal access tokens</div>
      <UserPatsBody rows={rows} error={error} onRevoke={p => { void revoke(p); }} />
    </div>
  );
}
