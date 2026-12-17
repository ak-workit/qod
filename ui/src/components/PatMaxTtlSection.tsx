import { useState } from 'react';
import { api, errorMessage } from '../api/client';
import type { TenantResponse } from '../api/types';
import { DAY_SEC, limitWords, stopsConfirmText } from '../auth/patLifetime';
import { EditIcon } from './Icons';
import { Modal } from './Modal';

/** The tenant's maximum personal access token lifetime, on the access control page. A lower value
  * stops at once the live tokens it puts past their bound, so a save first asks the server how many
  * (a dry run) and confirms when there are any. Users with a value of their own keep theirs. */
export function PatMaxTtlSection({ tenant, onSaved }: { tenant: TenantResponse; onSaved: () => void }) {
  const current = tenant.patMaxTtlSec ?? null;
  const [editing, setEditing] = useState(false);
  const [days, setDays] = useState('');
  const [error, setError] = useState<string | null>(null);

  function openEditor() {
    setDays(current ? String(current / DAY_SEC) : '');
    setError(null);
    setEditing(true);
  }

  async function save(ev: React.FormEvent) {
    ev.preventDefault();
    setError(null);
    const t = days.trim();
    const maxTtlSec = t === '' ? 0 : Math.round(Number(t) * DAY_SEC);
    if (!Number.isFinite(maxTtlSec) || maxTtlSec < 0) {
      setError('Enter a number of days, or leave it blank for no limit.');
      return;
    }
    try {
      const preview = await api.setTenantPatMaxTtl({ tenant: tenant.name, maxTtlSec, dryRun: true });
      if (preview.stops > 0 && !window.confirm(stopsConfirmText(preview.stops, preview.stopsCaller))) return;
      await api.setTenantPatMaxTtl({ tenant: tenant.name, maxTtlSec });
      setEditing(false);
      onSaved();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  return (
    <div className="card">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem' }}>
        <div className="card-title" style={{ margin: 0 }}>Personal access tokens</div>
        {!editing && (
          <button className="icon-btn" title="Edit" aria-label="Edit token lifetime" onClick={openEditor}><EditIcon /></button>
        )}
      </div>
      <p className="subtle">
        The longest any personal access token of this tenant's users may live. A lower value stops
        older tokens at once. A user given a value of their own (Users) keeps theirs.
      </p>
      <table>
        <tbody>
          <tr>
            <th style={{ textAlign: 'left', width: 160 }}>Maximum lifetime</th>
            <td>{current ? `${limitWords(current)} limit` : <span className="subtle">none</span>}</td>
          </tr>
        </tbody>
      </table>
      {editing && (
        <Modal maxWidth={480} onClose={() => { setEditing(false); setError(null); }}>
          <div className="card-title">Token lifetime</div>
          <form onSubmit={save}>
            {error && <div className="login-err">Error: {error}</div>}
            <label>
              Maximum lifetime (days)
              <input type="number" min="0" step="any" value={days}
                onChange={ev => setDays(ev.target.value)} placeholder="blank: no limit" />
            </label>
            <div className="row" style={{ gap: 8, marginTop: '1rem', justifyContent: 'flex-end' }}>
              <button type="button" className="cancel-button" style={{ minWidth: '7rem' }}
                onClick={() => { setEditing(false); setError(null); }}>Cancel</button>
              <button type="submit" style={{ minWidth: '7rem' }}>Save</button>
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}
