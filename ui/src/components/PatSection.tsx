import { FormEvent, useEffect, useState } from 'react';
import { api, errorMessage } from '../api/client';
import type { PatEntry, PatScope, PatToolEntry, ProfilePool } from '../api/types';
import {
  TOOL_GROUPS, clearGroup, missesRest, pickedIn, replaceGroup, selectAllInGroup, toolOptions,
} from '../api/patTools';
import { useAuth } from '../auth/AuthContext';
import {
  type PatFormValues, latestExpiryLocal, limitDuration, limitReason, liveDescendantCount, patActions,
  patCreateRequest, patStatus, replaceFormValues, revokeOldLabel,
} from '../auth/patLifetime';
import { usePatMaximum } from '../auth/usePatMaximum';
import { adminStanding } from '../auth/patAdmin';
import ConnectTabs from './ConnectTabs';
import MultiSelectDropdown from './MultiSelectDropdown';

const VERB_CEILINGS = ['RO', 'RW', 'DDL', 'ALL'] as const;

// Compact scope summary for a listing row, e.g. "RO · acme_db · 3 tools".
// An axis the server left unrestricted arrives as JSON `null`, not as a missing
// key: the DTO codec runs under `Configuration.default.withDefaults`, which
// encodes `None` as `null` rather than dropping it. So this must be a loose
// `== null` (matching null AND undefined); a strict `=== undefined` misses the
// real wire shape and throws on `values.length`.
function fmtAxis(values: string[] | null | undefined, noun: string): string | null {
  if (values == null) return null;
  if (values.length === 0) return `no ${noun}s`;
  if (values.length === 1) return values[0];
  return `${values.length} ${noun}s`;
}

export function scopeSummary(scope: PatScope | null | undefined): string {
  const parts: string[] = [];
  if (scope?.verbCeiling) parts.push(scope.verbCeiling);
  const standing = adminStanding(scope);
  if (standing === 'dropped') parts.push('no admin');
  if (standing === 'dropped-on-api') parts.push('no admin on the API');
  const database = fmtAxis(scope?.databases, 'database');
  if (database) parts.push(database);
  const pool = fmtAxis(scope?.pools, 'pool');
  if (pool) parts.push(pool);
  const role = fmtAxis(scope?.roles, 'role');
  if (role) parts.push(role);
  const tool = fmtAxis(scope?.tools, 'tool');
  if (tool) parts.push(tool);
  if (scope?.stmtTimeoutMs != null) parts.push(`${scope.stmtTimeoutMs} ms timeout`);
  if (scope?.maxRows != null) parts.push(`${scope.maxRows} row cap`);
  if (scope?.branchOnly) parts.push('branch only');
  return parts.length > 0 ? parts.join(' · ') : 'unrestricted';
}

// One axis, spelled out for the hover detail. The null-versus-empty distinction is
// load-bearing on the server and invisible in the compact summary: an absent axis
// means unrestricted, an empty array means nothing at all is permitted. A token
// scoped to no tools and one scoped to every tool both render as no entry in the
// summary, so this is where that difference becomes legible.
const DETAIL_MAX = 12;

const ADMIN_DETAIL = {
  inherited: 'inherited from owner',
  dropped: 'dropped',
  'dropped-on-api': 'dropped on the REST API, kept on MCP for the listed tools',
} as const;

function axisDetail(values: string[] | null | undefined, label: string): string {
  if (values == null) return `${label}: unrestricted`;
  if (values.length === 0) return `${label}: none`;
  if (values.length <= DETAIL_MAX) return `${label}: ${values.join(', ')}`;
  const shown = values.slice(0, DETAIL_MAX).join(', ');
  return `${label}: ${shown}, +${values.length - DETAIL_MAX} more`;
}

// Full breakdown for the Scope cell's hover, as plain text for a `title`
// attribute. Deliberately lists every axis, including the unrestricted ones, so
// the reader can tell "this axis was never scoped" from "I forgot to look".
function scopeDetail(scope: PatScope | null | undefined): string {
  if (scope == null) return 'Unrestricted on every axis.';
  return [
    `Verb ceiling: ${scope.verbCeiling ?? 'unrestricted'}`,
    `Admin: ${ADMIN_DETAIL[adminStanding(scope)]}`,
    axisDetail(scope.databases, 'Databases'),
    axisDetail(scope.pools, 'Pools'),
    axisDetail(scope.roles, 'Roles'),
    axisDetail(scope.tools, 'Tools'),
    `Row cap: ${scope.maxRows != null ? scope.maxRows : 'unrestricted'}`,
    `Statement timeout: ${
      scope.stmtTimeoutMs != null ? `${scope.stmtTimeoutMs} ms` : 'unrestricted'
    }`,
    `Writes: ${scope.branchOnly ? 'only on a branch' : 'as your own permissions allow'}`,
  ].join('\n');
}

// A listed token's row: dimmed once it no longer works, marked while the Replace form copies it.
function rowClass(live: boolean, replacing: boolean): string | undefined {
  const classes = [live ? null : 'cred-inactive', replacing ? 'cred-editing' : null].filter(Boolean);
  return classes.length > 0 ? classes.join(' ') : undefined;
}

function shortTs(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toLocaleDateString() + ' ' + d.toLocaleTimeString();
  } catch { return iso; }
}

type PatForm = PatFormValues;

const EMPTY_PAT_FORM: PatForm = {
  name: '', expiry: '', roles: '', databases: '', pools: '', tools: '', toolPicks: [],
  verbCeiling: '', dropAdmin: false, stmtTimeoutMs: '', maxRows: '', branchOnly: false,
};

type ListAxis = 'roles' | 'databases' | 'pools' | 'tools';

/** The caller's personal access tokens, on the profile page: the list first, a create form opened
  * on demand, and a just-created token shown once with a copy action. A token is immutable once
  * minted, so a listed token can only be revoked (active, or expired by a maximum that a later
  * raise would lift) or deleted from the list (revoked or expired), or replaced: Replace opens the
  * create form filled from the token, and can revoke the old one once the new one exists. */
export function PatSection() {
  const [pats, setPats] = useState<PatEntry[] | null>(null);
  const [form, setForm] = useState<PatForm>(EMPTY_PAT_FORM);
  const [creating, setCreating] = useState(false);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [minted, setMinted] = useState<{ name: string; token: string; scope: Pick<PatScope, 'pools' | 'databases'> } | null>(null);
  const { tenant, superuser, staff, clientConfig, mcpOAuth, refreshTokenNotices } = useAuth();
  // The token a Replace copies, while its form is open; null for a plain create.
  const [replacing, setReplacing] = useState<PatEntry | null>(null);
  const [revokeOld, setRevokeOld] = useState(false);
  const patMax = usePatMaximum();
  // The caller's pools, for the SQL setups shown under a freshly created token.
  const [profilePools, setProfilePools] = useState<ProfilePool[]>([]);
  const [copied, setCopied] = useState(false);
  // The names valid on the tools axis, for the picker; null while loading and when loading failed
  // (`toolsFailed`), where the form falls back to the free-text field so it still works.
  const [toolCatalog, setToolCatalog] = useState<PatToolEntry[] | null>(null);
  const [toolsFailed, setToolsFailed] = useState(false);

  async function load() {
    try {
      setPats((await api.listPats()).tokens);
    } catch (e) {
      setPats([]);
      setErr(errorMessage(e));
    }
  }

  async function loadTools() {
    try {
      setToolCatalog((await api.patTools()).tools);
      setToolsFailed(false);
    } catch {
      setToolsFailed(true);
    }
  }

  useEffect(() => {
    void load(); void loadTools();
    api.profilePools().then(r => setProfilePools(r.pools)).catch(() => setProfilePools([]));
  }, []);

  function set<K extends keyof PatForm>(name: K, value: PatForm[K]) {
    setForm(f => ({ ...f, [name]: value }));
  }

  function openCreate() {
    setForm({ ...EMPTY_PAT_FORM, expiry: latestExpiryLocal(new Date(), patMax) });
    setReplacing(null);
    setCreating(true);
    setErr('');
    setMinted(null);
  }

  function openReplace(p: PatEntry) {
    setForm({ ...EMPTY_PAT_FORM, ...replaceFormValues(p, new Date(), patMax) });
    setReplacing(p);
    setRevokeOld(false);
    setCreating(true);
    setErr('');
    setMinted(null);
  }

  function cancelForm() {
    setCreating(false);
    setReplacing(null);
  }

  // An axis the replaced token reached nothing on: a blank field keeps it so (replaceAxis).
  function noneOnOld(axis: ListAxis): boolean {
    return replacing?.scope?.[axis]?.length === 0;
  }

  function listPlaceholder(axis: ListAxis, otherwise: string): string {
    return noneOnOld(axis) ? 'none, as on the old token' : otherwise;
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setErr('');
    setCopied(false);
    setBusy(true);
    try {
      // A Replace never widens and never renames: see patCreateRequest.
      const req = patCreateRequest(form, replacing, toolCatalog != null);
      const resp = await api.createPat(req);
      setMinted({ name: resp.name, token: resp.token, scope: { pools: req.pools, databases: req.databases } });
      setForm(EMPTY_PAT_FORM);
      setCreating(false);
      const replaced = replacing;
      setReplacing(null);
      // The old token is revoked only once the new one exists; a failure here leaves the new token
      // created and shown, so the form is not offered again.
      if (replaced && revokeOld) {
        try {
          await api.revokePat(replaced.id);
        } catch (e) {
          setErr(`The new token was created, but the old one was not revoked: ${errorMessage(e)}`);
        }
      }
      await load();
      void refreshTokenNotices();
    } catch (e) {
      setErr(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  async function revoke(p: PatEntry) {
    if (!window.confirm(`Revoke token "${p.name}"? Clients using it stop working immediately.`)) return;
    setErr('');
    try {
      await api.revokePat(p.id);
      await load();
      void refreshTokenNotices();
    } catch (e) {
      setErr(errorMessage(e));
    }
  }

  async function remove(p: PatEntry) {
    if (!window.confirm(`Delete token "${p.name}" from the list? This cannot be undone.`)) return;
    setErr('');
    try {
      await api.deletePat(p.id);
      await load();
      void refreshTokenNotices();
    } catch (e) {
      setErr(errorMessage(e));
    }
  }

  async function copyMinted() {
    if (!minted) return;
    try {
      await navigator.clipboard.writeText(minted.token);
      setCopied(true);
    } catch {
      // Clipboard can be unavailable (http origin); the token stays selectable.
    }
  }

  const active = pats?.filter(p => patStatus(p, new Date()) === 'active').length ?? 0;
  // Revoking a token revokes every token made from it (Q10): the Replace form's checkbox names them.
  const alsoRevoked = replacing ? liveDescendantCount(replacing.id, pats ?? [], new Date()) : 0;
  // The old token can still be revoked: live, or stopped by a maximum that a raise would lift.
  const oldRevocable = replacing ? patActions(replacing, new Date()).includes('revoke') : false;
  return (
    <div className="card cred-section" style={{ marginBottom: 16 }}>
      <div className="cred-head">
        <div className="card-title" style={{ margin: 0 }}>
          Personal access tokens
          {pats && <span className="subtle cred-count">{active} active</span>}
        </div>
        {!creating && (
          <button type="button" className="link-button" onClick={openCreate} disabled={pats == null}>Create token</button>
        )}
      </div>
      <p className="subtle">
        Long-lived credentials for agents and scripts (MCP, CLI). A token acts with at most your
        permissions, narrowed by any restrictions you set when creating it, and can be revoked here
        at any time.
      </p>
      {err && <div className="login-err">{err}</div>}

      {minted && (
        <div className="login-notice cred-minted">
          <div>
            Token <strong>{minted.name}</strong> created. Copy it now: it is shown only once.
          </div>
          <code>{minted.token}</code>
          <div className="cred-form-actions" style={{ marginTop: 0 }}>
            <button type="button" onClick={copyMinted}>{copied ? 'Copied' : 'Copy'}</button>
            <button type="button" className="secondary" onClick={() => setMinted(null)}>Done</button>
          </div>
          <ConnectTabs cred={{ kind: 'token', token: minted.token }} tenant={tenant ?? ''} origin={window.location.origin}
            pools={profilePools} scope={minted.scope} clientConfig={clientConfig}
            who={{ superuser, staff }} mcpOAuth={mcpOAuth} />
        </div>
      )}

      {pats == null ? (
        <div className="subtle">Loading...</div>
      ) : pats.length === 0 ? (
        !creating && (
          <div className="empty">
            No tokens yet. Create one for each agent or script, so each can be revoked on its own.
          </div>
        )
      ) : (
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Scope</th>
              <th>Created</th>
              <th>Expires</th>
              <th>Last used</th>
              <th>Status</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {pats.map(p => {
              const now = new Date();
              const status = patStatus(p, now);
              const actions = patActions(p, now);
              const reason = limitReason(p.limitedBy, patMax);
              return (
                <tr key={p.id} className={rowClass(status === 'active', replacing?.id === p.id)}>
                  <td><code>{p.name}</code></td>
                  <td className="subtle">
                    <div title={scopeDetail(p.scope)} style={{ cursor: 'help' }}>
                      {scopeSummary(p.scope)}
                    </div>
                    {p.parentId && (
                      <div style={{ fontSize: '0.85em' }}>
                        depth {p.depth ?? 0}, delegated from {p.parentId}
                      </div>
                    )}
                  </td>
                  <td className="subtle">{shortTs(p.createdAt)}</td>
                  <td className="subtle">
                    {p.expiresAt ? shortTs(p.expiresAt) : 'never'}
                    {reason && status !== 'revoked' && <div style={{ fontSize: '0.85em' }}>{reason}</div>}
                  </td>
                  <td className="subtle">{p.lastUsedAt ? shortTs(p.lastUsedAt) : 'never'}</td>
                  <td>
                    <span className={`badge ${status === 'active' ? 'good' : 'bad'}`}>{status}</span>
                    {p.expiring && status === 'active' && (
                      <span className="badge warn" style={{ marginLeft: 6 }}>expiring</span>
                    )}
                  </td>
                  <td className="cred-actions">
                    <button type="button" className="secondary" onClick={() => openReplace(p)}>Replace</button>
                    {actions.includes('revoke') && (
                      <button className="danger" type="button" onClick={() => { void revoke(p); }}>Revoke</button>
                    )}
                    {actions.includes('delete') && (
                      <button className="danger" type="button" onClick={() => { void remove(p); }}>Delete</button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}

      {creating && (
        <form onSubmit={submit} className="cred-form">
          <div className="cred-form-title">{replacing ? `Replace token ${replacing.name}` : 'New token'}</div>
          <div className="cred-grid">
            <label>
              Name
              <input value={form.name} onChange={e => set('name', e.target.value)}
                placeholder="claude-code" autoFocus />
            </label>
            <label>
              {patMax ? `Expires (at most ${limitDuration(patMax)})` : 'Expires (optional)'}
              <input type="datetime-local" value={form.expiry}
                max={latestExpiryLocal(new Date(), patMax) || undefined}
                onChange={e => set('expiry', e.target.value)} />
            </label>
          </div>
          <div className="cred-form-subtitle">
            Restrictions (optional). A blank field leaves that axis as your own permissions allow.
          </div>
          <div className="cred-grid">
            <label>
              Databases
              <input value={form.databases} onChange={e => set('databases', e.target.value)}
                placeholder={listPlaceholder('databases', 'comma-separated')} />
            </label>
            <label>
              Pools
              <input value={form.pools} onChange={e => set('pools', e.target.value)}
                placeholder={listPlaceholder('pools', 'comma-separated')} />
            </label>
            <label>
              Roles
              <input value={form.roles} onChange={e => set('roles', e.target.value)}
                placeholder={listPlaceholder('roles', 'comma-separated')} />
            </label>
            {!toolCatalog && toolsFailed && (
              <label>
                Tools
                <input value={form.tools} onChange={e => set('tools', e.target.value)}
                  placeholder={listPlaceholder('tools', 'comma-separated (tool list unavailable)')} />
              </label>
            )}
            <label>
              Verb ceiling
              <select value={form.verbCeiling} onChange={e => set('verbCeiling', e.target.value)}>
                <option value="">(unrestricted)</option>
                {VERB_CEILINGS.map(v => <option key={v} value={v}>{v}</option>)}
              </select>
            </label>
            <label>
              Row cap
              <input type="number" min={1} value={form.maxRows} onChange={e => set('maxRows', e.target.value)} placeholder="unrestricted" />
            </label>
            <label>
              Statement timeout, ms
              <input type="number" min={1} value={form.stmtTimeoutMs} onChange={e => set('stmtTimeoutMs', e.target.value)} placeholder="unrestricted" />
            </label>
            <label className="checkbox-label cred-check">
              <input type="checkbox" checked={form.dropAdmin} onChange={e => set('dropAdmin', e.target.checked)} />
              {' '}Drop admin standing on this token (implied by databases, pools, roles, branch only or a read-write or DDL ceiling)
            </label>
            <label className="checkbox-label cred-check">
              <input type="checkbox" checked={form.branchOnly} onChange={e => set('branchOnly', e.target.checked)} />
              {' '}Writes only on a branch
            </label>
            {toolCatalog && (
              <div className="cred-wide">
                <div className="cred-tools">
                  {TOOL_GROUPS.map(({ group, caption }) => (
                    <MultiSelectDropdown
                      key={group}
                      caption={caption}
                      options={toolOptions(toolCatalog, group)}
                      selected={pickedIn(toolCatalog, group, form.toolPicks)}
                      onChange={values => set('toolPicks', replaceGroup(toolCatalog, group, form.toolPicks, values))}
                      onSelectAll={() => set('toolPicks', selectAllInGroup(toolCatalog, group, form.toolPicks))}
                      onClear={() => set('toolPicks', clearGroup(toolCatalog, group, form.toolPicks))}
                      placeholder="None selected"
                    />
                  ))}
                </div>
                <div className="subtle">
                  {noneOnOld('tools')
                    ? 'Tools: the old token reached no tool, and nothing selected keeps it so.'
                    : 'Tools: nothing selected leaves the tools axis as your own permissions allow.'}
                </div>
                {missesRest(toolCatalog, form.toolPicks) && (
                  <div className="cred-tools-note">
                    This token will not reach the REST data edge: add REST data edge (rest) under
                    Other surfaces to keep it.
                  </div>
                )}
              </div>
            )}
          </div>
          {replacing && oldRevocable && (
            <label className="checkbox-label" style={{ marginTop: '1rem' }}>
              <input type="checkbox" checked={revokeOld} onChange={e => setRevokeOld(e.target.checked)} />
              {' '}{revokeOldLabel(replacing, new Date())}
              {alsoRevoked > 0 &&
                `; this also revokes the ${alsoRevoked} live ${alsoRevoked === 1 ? 'token' : 'tokens'} made from it`}
            </label>
          )}
          <div className="cred-form-actions">
            <button type="submit" disabled={busy || !form.name.trim()}>
              {busy ? 'Creating...' : 'Create token'}
            </button>
            <button type="button" className="secondary" onClick={cancelForm} disabled={busy}>Cancel</button>
          </div>
        </form>
      )}
    </div>
  );
}
