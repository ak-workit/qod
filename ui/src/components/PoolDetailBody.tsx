import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ApiError, api, errorMessage } from '../api/client';
import type { NodeInfo, PoolResponse } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { DeleteIcon } from './Icons';
import { CpuLimitSlider, MemLimitSlider } from './LimitSlider';
import { Modal } from './Modal';
import { NodeHealthBadge } from './NodeHealthBadge';
import PoolConnectPanel from './PoolConnectPanel';
import Tabs from './Tabs';
import { dashboardPath, poolsPath } from '../nav/links';
import { initSqlToSend } from '../api/initSql';


/** Header (title + Back button) + the four-tab body for one pool. No
  * breadcrumb -- callers compose that themselves. */
export default function PoolDetailBody({
  tenant,
  tenantDb,
  pool,
  onBack,
}: {
  tenant:    string;
  tenantDb:  string;
  pool:      string;
  /** Custom Back-button handler. When provided, the header renders a
    * "Back to pools" button that calls this (used by PoolSection to
    * collapse the inline view). When omitted, the header falls back to
    * a `<Link>` back to the tenant's pools page (used by the standalone
    * `/t/:tenant/pools/:tenantDb/:pool` route). */
  onBack?:   () => void;
}) {

  const { superuser: isSuperuser } = useAuth();
  const navigate = useNavigate();
  const [data, setData] = useState<PoolResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);
  const [suspendErr, setSuspendErr] = useState<string | null>(null);
  // The Suspend split-button's menu (Hibernate / Drain / Kill). Closed on any
  // press OUTSIDE the widget. Two subtleties: listen on mousedown (the opening
  // click's own bubble would otherwise reach a click listener attached in the
  // same discrete-event flush and close the menu instantly), and scope by the
  // wrapper ref so presses on the toggle or the items never count as outside.
  const [suspendMenuOpen, setSuspendMenuOpen] = useState(false);
  const suspendMenuRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!suspendMenuOpen) return;
    const close = (ev: MouseEvent) => {
      if (
        suspendMenuRef.current &&
        ev.target instanceof Node &&
        suspendMenuRef.current.contains(ev.target)
      ) return;
      setSuspendMenuOpen(false);
    };
    document.addEventListener('mousedown', close);
    return () => document.removeEventListener('mousedown', close);
  }, [suspendMenuOpen]);

  // Scale modal state, moved here from the pool list (the detail panel owns
  // every lifecycle action). Counter shape mirrors the create form.
  const [scaleOpen, setScaleOpen]   = useState(false);
  const [scaleRo, setScaleRo]       = useState(0);
  const [scaleWo, setScaleWo]       = useState(0);
  const [scaleDual, setScaleDual]   = useState(0);
  const [scaleForce, setScaleForce] = useState(false);
  const [scaleErr, setScaleErr]     = useState<string | null>(null);

  // Pool init SQL edit (pool/setInitSql). null = untouched: nothing is sent, so a save never
  // vouches for (or demotes) a text nobody edited.
  const [initSqlDraft, setInitSqlDraft]   = useState<string | null>(null);
  const [initSqlSaving, setInitSqlSaving] = useState(false);
  const [initSqlNote, setInitSqlNote]     = useState<string | null>(null);
  const [splitSaving, setSplitSaving]     = useState(false);
  const [exportsSaving, setExportsSaving] = useState(false);
  // Statement time limit edit (pool/setStatementTimeout). null = untouched.
  const [stmtDraft, setStmtDraft]         = useState<string | null>(null);
  const [stmtSaving, setStmtSaving]       = useState(false);

  // Pool resource edit state (Nodes tab). Checkbox enables; slider sets the value.
  const [resCpuEnabled, setResCpuEnabled] = useState(false);
  const [resCpuSlider, setResCpuSlider]   = useState(2);
  const [resMemEnabled, setResMemEnabled] = useState(false);
  const [resMemSlider, setResMemSlider]   = useState(8);
  const [resSaving, setResSaving]         = useState(false);
  const [resInitialized, setResInitialized] = useState(false);
  // Round-trip flags: true when the stored API value can be represented exactly
  // by the slider (so slider state is canonical for that dimension).
  const [cpuRoundTrips, setCpuRoundTrips] = useState(false);
  const [memRoundTrips, setMemRoundTrips] = useState(false);
  // Touch flags: set true when the user actively interacts with a dimension.
  // An untouched dimension whose stored value does NOT round-trip is preserved
  // verbatim on Save so an operator-set millicore / MiB value isn't silently
  // clamped by the slider.
  const [cpuTouched, setCpuTouched] = useState(false);
  const [memTouched, setMemTouched] = useState(false);
  // Raw stored values kept for verbatim preservation on untouched dimensions.
  const [rawCpu, setRawCpu]       = useState('');
  const [rawMemory, setRawMemory] = useState('');

  useEffect(() => {
    if (!tenant || !tenantDb || !pool) return;
    let cancelled = false;
    const fetchOnce = () =>
      api.poolStatus(tenant, tenantDb, pool)
        .then(r => { if (!cancelled) setData(r); })
        .catch(e => { if (!cancelled) setError(String(e)); });
    fetchOnce();
    const id = setInterval(fetchOnce, 2000);
    return () => { cancelled = true; clearInterval(id); };
  }, [tenant, tenantDb, pool]);

  // Populate slider state from the first successful poll; ignore
  // subsequent polls so in-progress edits are not overwritten.
  useEffect(() => {
    if (data && !resInitialized) {
      const storedCpu = data.cpu || '';
      const storedMem = data.memory || '';
      setRawCpu(storedCpu);
      setRawMemory(storedMem);

      if (storedCpu) {
        const parsed = parseFloat(storedCpu);
        // A CPU value round-trips through the slider only when it is a plain
        // decimal number (no suffix) in the slider range [0.5, 128].
        const rt = /^\d+(\.\d+)?$/.test(storedCpu) && !isNaN(parsed) && parsed >= 0.5 && parsed <= 128;
        setCpuRoundTrips(rt);
        if (rt) {
          setResCpuEnabled(true);
          setResCpuSlider(parsed);
        }
      }

      if (storedMem) {
        const parsed = parseInt(storedMem.replace(/Gi$/, ''), 10);
        // A memory value round-trips only when it is an integer Gi value in
        // the slider range [1, 1024].
        const rt = /^\d+Gi$/.test(storedMem) && !isNaN(parsed) && parsed >= 1 && parsed <= 1024;
        setMemRoundTrips(rt);
        if (rt) {
          setResMemEnabled(true);
          setResMemSlider(parsed);
        }
      }

      setResInitialized(true);
    }
  }, [data, resInitialized]);

  async function saveResources() {
    setResSaving(true);
    setActionErr(null);
    try {
      // For each dimension: if the user touched it (or the stored value round-
      // trips cleanly through the slider) we send the slider-derived value.
      // Otherwise we preserve the raw API-set value verbatim so an operator
      // who set cpu="500m" via the API and then opens this page and clicks
      // Save without touching the slider doesn't lose their setting.
      const cpu = (cpuTouched || cpuRoundTrips)
        ? (resCpuEnabled ? String(resCpuSlider) : '')
        : rawCpu;
      const memory = (memTouched || memRoundTrips)
        ? (resMemEnabled ? `${resMemSlider}Gi` : '')
        : rawMemory;
      await api.setPoolResources({ tenant, tenantDb, pool, cpu, memory });
    } catch (e) {
      setActionErr(errorMessage(e));
    } finally {
      setResSaving(false);
    }
  }

  async function saveInitSql() {
    if (data == null) return;
    const toSend = initSqlToSend(data.initSql, initSqlDraft ?? '', initSqlDraft != null);
    if (toSend === undefined) return;
    setInitSqlSaving(true);
    setActionErr(null);
    setInitSqlNote(null);
    try {
      const r = await api.setPoolInitSql({ tenant, tenantDb, pool, initSql: toSend });
      setData(r);
      setInitSqlDraft(null);
      if (r.initSqlWarning) setInitSqlNote(`Init SQL not checked: ${r.initSqlWarning}`);
    } catch (e) {
      setActionErr(errorMessage(e));
    } finally {
      setInitSqlSaving(false);
    }
  }

  /** Turns distributed queries on or off. The box shows the stored state the response carries, so a
    * refusal leaves it as it was. */
  async function saveSplit(split: boolean) {
    setSplitSaving(true);
    setActionErr(null);
    try {
      setData(await api.setPoolSplit({ tenant, tenantDb, pool, split }));
    } catch (e) {
      setActionErr(errorMessage(e));
    } finally {
      setSplitSaving(false);
    }
  }

  /** Makes every export of the database run on this pool, or ends that. The box shows the stored
    * state, as the one above does. */
  async function saveExports(enabled: boolean) {
    setExportsSaving(true);
    setActionErr(null);
    try {
      setData(await api.setPoolExports({ tenant, tenantDb, pool, enabled }));
    } catch (e) {
      setActionErr(errorMessage(e));
    } finally {
      setExportsSaving(false);
    }
  }

  /** Sets the pool's statement time limit, or with `seconds` undefined takes the manager's. */
  async function saveStatementTimeout(seconds: number | undefined) {
    setStmtSaving(true);
    setActionErr(null);
    try {
      setData(await api.setPoolStatementTimeout({
        tenant, tenantDb, pool,
        ...(seconds === undefined ? {} : { statementTimeoutSec: seconds }),
      }));
      setStmtDraft(null);
    } catch (e) {
      setActionErr(errorMessage(e));
    } finally {
      setStmtSaving(false);
    }
  }

  if (error) return <p style={{ color: 'red' }}>Error: {error}</p>;
  if (!data)  return <p>Loading…</p>;

  const stmtLimit = data.effectiveStatementTimeoutSec;
  const stmtOwn   = data.statementTimeoutSec;
  const stmtValue = stmtDraft ?? (stmtOwn == null ? '' : String(stmtOwn));
  const stmtParsed = /^\d+$/.test(stmtValue.trim()) ? Number(stmtValue.trim()) : null;

  async function toggleQuarantine(n: NodeInfo) {
    if (!data) return;
    if (!n.quarantined) {
      const peers = data.nodes.filter(r =>
        r.nodeId !== n.nodeId && r.healthy && !r.draining && !r.quarantined);
      const lastWarning = peers.length === 0
        ? '\n\nWARNING: this is the pool\'s last routable node. The pool will refuse new statements until it is un-quarantined.'
        : '';
      if (!window.confirm(
        `Quarantine node "${n.nodeId}"?\n\n` +
        `New statements stop routing to it; running statements finish normally. ` +
        `Only an explicit un-quarantine restores it.${lastWarning}`)) return;
    }
    try {
      const req = { tenant, tenantDb, pool, nodeId: n.nodeId };
      if (n.quarantined) await api.unquarantineNode(req);
      else await api.quarantineNode(req);
      setActionErr(null);
    } catch (e) {
      setActionErr(errorMessage(e));
    }
  }

  async function restartNode(n: NodeInfo) {
    if (!window.confirm(
      `Restart node "${n.nodeId}"?\n\n` +
      `All statements currently running on it will fail. ` +
      `The node respawns with the same id and comes back un-quarantined.`)) return;
    try {
      await api.restartNode({ tenant, tenantDb, pool, nodeId: n.nodeId });
      setActionErr(null);
    } catch (e) {
      setActionErr(errorMessage(e));
    }
  }

  function openScale() {
    if (!data) return;
    setScaleRo(data.nodes.filter(n => n.role === 'READONLY'  || n.role === 'ReadOnly').length);
    setScaleWo(data.nodes.filter(n => n.role === 'WRITEONLY' || n.role === 'WriteOnly').length);
    setScaleDual(data.nodes.filter(n => n.role === 'DUAL'    || n.role === 'Dual').length);
    setScaleForce(false);
    setScaleErr(null);
    setScaleOpen(true);
  }
  function closeScale() { setScaleOpen(false); setScaleErr(null); }

  async function submitScale(ev: React.FormEvent) {
    ev.preventDefault();
    setScaleErr(null);
    const target = scaleRo + scaleWo + scaleDual;
    const req = {
      tenant, tenantDb, pool,
      targetSize: target,
      roleDistribution: { writeonly: scaleWo, readonly: scaleRo, dual: scaleDual },
      force: scaleForce,
    };
    async function applyAndClose() {
      await api.scalePool(req);
      const r = await api.poolStatus(tenant, tenantDb, pool);
      setData(r);
      setScaleOpen(false);
    }
    try {
      await applyAndClose();
    } catch (e) {
      // A hibernated pool refuses scaling (409 pool_suspended) so the sweep and
      // the operator never fight; offer the resume-then-scale chain instead of
      // parroting the refusal.
      if (e instanceof ApiError && e.code === 'pool_suspended') {
        const wake = window.confirm(
          'This pool is hibernated (scaled to zero, reservation kept).\n\n' +
          `Resume it and scale to ${target} node(s)?`
        );
        if (!wake) {
          setScaleErr(String(e));
          return;
        }
        try {
          await api.resumePool({ tenant, tenantDb, pool });
          await applyAndClose();
        } catch (e2) {
          setScaleErr(String(e2));
        }
        return;
      }
      setScaleErr(String(e));
    }
  }

  /** Shared tail of every suspend-menu action: confirm, run, refetch. */
  async function runPoolAction(confirmText: string, action: () => Promise<unknown>) {
    setSuspendErr(null);
    if (!window.confirm(confirmText)) return;
    try {
      await action();
      const r = await api.poolStatus(tenant, tenantDb, pool);
      setData(r);
    } catch (e) {
      setSuspendErr(errorMessage(e));
    }
  }

  function handleHibernate() {
    void runPoolAction(
      `Suspend pool "${tenantDb}/${pool}"?\n\n` +
        'The pool hibernates: nodes stop, but the pool and its data are NOT deleted.\n' +
        'It wakes automatically on the next incoming query (first statement waits for the node to spawn), or manually via the Wake button.',
      () => api.suspendPool({ tenant, tenantDb, pool })
    );
  }

  function handleWake() {
    void runPoolAction(
      `Wake pool "${tenantDb}/${pool}"?\n\n` +
        'Nodes respawn and the pool resumes serving queries.',
      () => api.resumePool({ tenant, tenantDb, pool })
    );
  }

  function handleStop(force: boolean) {
    const mode = force ? 'KILL' : 'DRAIN';
    void runPoolAction(
      `Stop pool "${tenantDb}/${pool}" (${mode})?\n\n` +
        'The pool scales down to 0 nodes but is NOT deleted; scale it back up later.\n\n' +
        (force
          ? 'Nodes stop immediately; outstanding queries fail.'
          : 'Nodes stop accepting new queries first, then shut down.'),
      () => api.stopPool({ tenant, tenantDb, pool, force })
    );
  }

  async function handleDelete() {
    setSuspendErr(null);
    if (!window.confirm(
      `Delete pool "${tenantDb}/${pool}"?\n\n` +
        'This permanently removes the pool and all its nodes.\n' +
        'Running nodes are force-stopped; outstanding queries fail.'
    )) return;
    try {
      await api.deletePool({ tenant, tenantDb, pool, force: true });
      if (onBack) onBack();
      else navigate(poolsPath(tenant));
    } catch (e) {
      setSuspendErr(errorMessage(e));
    }
  }

  const nodesTab = (
    <div className="card">
      <div className="card-title">Nodes</div>
      <div style={{ marginBottom: '0.75rem' }}>
        <div className="row" style={{ gap: 20, alignItems: 'flex-end', flexWrap: 'wrap' }}>
          <div>
            {rawCpu && !cpuRoundTrips && !cpuTouched ? (
              <div style={{ marginBottom: 4 }}>
                <span className="subtle">CPU: {rawCpu} (set via API)</span>
                {' '}
                <button
                  type="button"
                  className="copy-btn"
                  onClick={() => {
                    const parsed = parseFloat(rawCpu);
                    setResCpuSlider(isNaN(parsed) ? 2 : Math.min(128, Math.max(0.5, parsed)));
                    setResCpuEnabled(true);
                    setCpuTouched(true);
                  }}
                >Adjust with slider</button>
              </div>
            ) : (
              <>
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, marginBottom: 4 }}>
                  <input
                    type="checkbox"
                    checked={resCpuEnabled}
                    onChange={e => { setResCpuEnabled(e.target.checked); setCpuTouched(true); }}
                  />
                  CPU limit
                </label>
                {resCpuEnabled && (
                  <CpuLimitSlider
                    value={resCpuSlider}
                    onChange={v => { setResCpuSlider(v); setCpuTouched(true); }}
                  />
                )}
              </>
            )}
          </div>
          <div>
            {rawMemory && !memRoundTrips && !memTouched ? (
              <div style={{ marginBottom: 4 }}>
                <span className="subtle">Memory: {rawMemory} (set via API)</span>
                {' '}
                <button
                  type="button"
                  className="copy-btn"
                  onClick={() => {
                    const parsed = parseInt(rawMemory.replace(/Gi$/, ''), 10);
                    setResMemSlider(isNaN(parsed) ? 8 : Math.min(1024, Math.max(1, parsed)));
                    setResMemEnabled(true);
                    setMemTouched(true);
                  }}
                >Adjust with slider</button>
              </div>
            ) : (
              <>
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, marginBottom: 4 }}>
                  <input
                    type="checkbox"
                    checked={resMemEnabled}
                    onChange={e => { setResMemEnabled(e.target.checked); setMemTouched(true); }}
                  />
                  Memory limit
                </label>
                {resMemEnabled && (
                  <MemLimitSlider
                    value={resMemSlider}
                    onChange={v => { setResMemSlider(v); setMemTouched(true); }}
                  />
                )}
              </>
            )}
          </div>
          <div>
            <button
              type="button"
              disabled={resSaving}
              onClick={() => void saveResources()}
            >
              {resSaving ? 'Saving...' : 'Save'}
            </button>
          </div>
        </div>
        <p className="subtle" style={{ fontSize: '0.85em', marginTop: '0.4rem', marginBottom: 0 }}>
          Restart nodes to apply resource changes (Kubernetes only).
        </p>
      </div>
      <div style={{ marginBottom: '0.75rem' }}>
        <div style={{ fontWeight: 600, marginBottom: 4 }}>Distributed queries</div>
        <p className="subtle" style={{ marginTop: 0, marginBottom: 4 }}>
          Runs a large lone SELECT over this pool&rsquo;s DuckLake tables on several idle nodes when
          the manager expects it to finish sooner than on one. Applies from the next statement. Has
          no effect while the manager runs with QOD_SPLIT_ENABLED=false.
        </p>
        <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <input
            type="checkbox"
            checked={data.split ?? false}
            disabled={splitSaving}
            onChange={e => void saveSplit(e.target.checked)}
          />
          Distributed queries
        </label>
      </div>
      {/* A branch's pool goes with its branch, and never takes this. */}
      {!pool.startsWith('__br_') && (
        <div style={{ marginBottom: '0.75rem' }}>
          <div style={{ fontWeight: 600, marginBottom: 4 }}>Exports</div>
          <p className="subtle" style={{ marginTop: 0, marginBottom: 4 }}>
            When on, every query export of <code>{tenantDb}</code> runs on this pool, and the people
            who export need access to it. Turning it on takes it from the pool of the database that
            had it. The pool still takes ordinary queries.
          </p>
          <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <input
              type="checkbox"
              checked={data.exports ?? false}
              disabled={exportsSaving}
              onChange={e => void saveExports(e.target.checked)}
            />
            Use this pool for exports
          </label>
        </div>
      )}
      <div style={{ marginBottom: '0.75rem' }}>
        <div style={{ fontWeight: 600, marginBottom: 4 }}>Statement time limit</div>
        <p className="subtle" style={{ marginTop: 0, marginBottom: 4 }}>
          A statement still running past it is stopped on its node and answered as timed out.
          {' '}{stmtLimit == null ? 'Now: no limit' : `Now: ${stmtLimit} s`}
          {stmtOwn == null ? ", the manager's." : ', this pool\'s own.'} A tenant admin may set
          up to the manager&rsquo;s limit, and what a tenant admin sets never runs past it, even
          once the manager lowers it; only a superuser sets a longer one or none (0).
        </p>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <input
            type="number"
            min={0}
            placeholder="manager's limit"
            value={stmtValue}
            onChange={e => setStmtDraft(e.target.value)}
            style={{ width: '10rem' }}
          />
          <span className="subtle">seconds</span>
          <button
            type="button"
            disabled={stmtSaving || stmtParsed == null}
            onClick={() => stmtParsed != null && void saveStatementTimeout(stmtParsed)}
          >
            {stmtSaving ? 'Saving...' : 'Save'}
          </button>
          <button
            type="button"
            disabled={stmtSaving || stmtOwn == null}
            onClick={() => void saveStatementTimeout(undefined)}
          >
            Use the manager&rsquo;s
          </button>
        </div>
      </div>
      <div style={{ marginBottom: '0.75rem' }}>
        <label>Init SQL
          <p className="subtle" style={{ marginBottom: 4 }}>
            Runs at node boot after the catalog attach and before the federation SQL; edits take
            effect on the next node spawn. A tenant admin&rsquo;s init SQL runs only{' '}
            <code>SET</code>/<code>RESET</code> of allowlisted settings to a literal, read-only{' '}
            <code>PRAGMA</code>s and <code>INSTALL</code>/<code>LOAD</code> of allowlisted
            extensions; a superuser&rsquo;s runs as written.
            {data.initSql ? (data.initSqlTrusted
              ? ' Stored: written by a superuser, runs as written.'
              : ' Stored: written by a tenant admin, runs under the allowlist.') : ''}
          </p>
          <textarea
            rows={4}
            value={initSqlDraft ?? data.initSql ?? ''}
            onChange={ev => setInitSqlDraft(ev.target.value)}
          />
        </label>
        <button
          type="button"
          disabled={initSqlSaving ||
            initSqlToSend(data.initSql, initSqlDraft ?? '', initSqlDraft != null) === undefined}
          onClick={() => void saveInitSql()}
        >
          {initSqlSaving ? 'Saving...' : 'Save init SQL'}
        </button>
        {initSqlNote && <div className="subtle" role="status">{initSqlNote}</div>}
      </div>
      {actionErr && <div className="login-err">{actionErr}</div>}
      <table style={{ width: '100%', borderCollapse: 'collapse' }}>
        <thead>
          <tr>
            <th align="left">Node</th>
            <th align="left">Role</th>
            <th align="left">Host</th>
            <th align="left">Port</th>
            <th align="left">Status</th>
            <th align="left">Max concurrent</th>
            {isSuperuser && <th align="left">Actions</th>}
          </tr>
        </thead>
        <tbody>
          {data.nodes.map(n => (
            <tr key={n.nodeId} style={{ borderTop: '1px solid #eee' }}>
              <td>
                <Link
                  to={dashboardPath({ kind: 'tenant', tenant: data.tenant }, n.nodeId)}
                  style={{ textDecoration: 'none' }}
                >
                  <code>{n.nodeId}</code>
                </Link>
              </td>
              <td>{n.role}</td>
              <td>
                {n.serverName ? `${n.serverName} (${n.host})` : n.host}
                {n.serverState && n.serverState !== 'reachable' && (
                  <span className="badge warn" style={{ marginLeft: 6 }}>server unreachable</span>
                )}
              </td>
              <td>{n.port}</td>
              <td>
                <NodeHealthBadge node={n} showDetail />
              </td>
              <td>
                <input
                  type="number"
                  min={0}
                  defaultValue={n.maxConcurrent}
                  style={{ width: 60 }}
                  onBlur={async e => {
                    const max = Number(e.target.value);
                    if (Number.isFinite(max) && max !== n.maxConcurrent) {
                      await api.setMaxConcurrent({ tenant, tenantDb, pool, nodeId: n.nodeId, max });
                    }
                  }}
                />
                <span style={{ marginLeft: 4, color: '#888' }}>
                  {n.maxConcurrent === 0 ? '(unlimited)' : ''}
                </span>
              </td>
              {isSuperuser && (
                <td style={{ whiteSpace: 'nowrap' }}>
                  <button type="button" className="copy-btn" onClick={() => void toggleQuarantine(n)}>
                    {n.quarantined ? 'Unquarantine' : 'Quarantine'}
                  </button>{' '}
                  <button type="button" className="copy-btn" onClick={() => void restartNode(n)}>
                    Restart
                  </button>
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );

  const connectionsTab = (
    <>
      <p className="subtle" style={{ marginTop: 0 }}>
        Clients reach this pool through the FlightSQL edge or the DuckDB front door, which route each
        statement to one of its nodes.
      </p>
      <PoolConnectPanel key={`${tenant}/${tenantDb}/${pool}`} tenant={tenant} tenantDb={tenantDb} pool={pool} />
    </>
  );

  const placementTab = (
    <div className="card">
      <div className="card-title">Node placement</div>
      {(!data.cohorts || data.cohorts.length === 0) ? (
        <p style={{ color: '#888' }}>
          No placement plan: every node is scheduled wherever the cluster's
          default scheduler chooses (or, in local mode, as a child process).
          To pin nodes to specific node labels, recreate the pool
          and tick "Pin nodes to node labels (cohorts)" in the New pool form.
        </p>
      ) : (
        <>
          <p style={{ color: '#888', marginTop: 0 }}>
            The pool was created with {data.cohorts.length} cohort
            {data.cohorts.length === 1 ? '' : 's'}. Each cohort's nodes are
            scheduled only on Kubernetes nodes or fleet servers whose labels match every
            entry in its <code>nodeSelector</code>.
          </p>
          <table style={{ width: '100%', borderCollapse: 'collapse' }}>
            <thead>
              <tr>
                <th align="left">#</th>
                <th align="left">Roles</th>
                <th align="left">nodeSelector</th>
                <th align="left">Tolerations</th>
              </tr>
            </thead>
            <tbody>
              {data.cohorts.map((c, i) => {
                const selectorEntries = Object.entries(c.placement?.nodeSelector ?? {});
                const tolerations = c.placement?.tolerations ?? [];
                return (
                  <tr key={i} style={{ borderTop: '1px solid var(--border)' }}>
                    <td><code>{i + 1}</code></td>
                    <td>
                      {c.distribution.writeonly > 0 && <span>WO×{c.distribution.writeonly} </span>}
                      {c.distribution.readonly  > 0 && <span>RO×{c.distribution.readonly} </span>}
                      {c.distribution.dual      > 0 && <span>Dual×{c.distribution.dual}</span>}
                    </td>
                    <td>
                      {selectorEntries.length === 0
                        ? <span style={{ color: '#888' }}>(none)</span>
                        : selectorEntries.map(([k, v]) => (
                            <div key={k}><code>{k}={v}</code></div>
                          ))}
                    </td>
                    <td>
                      {tolerations.length === 0
                        ? <span style={{ color: '#888' }}>(none)</span>
                        : tolerations.map((t, ti) => (
                            <div key={ti}>
                              <code>
                                {t.key}
                                {t.operator && t.operator !== 'Equal' ? ` ${t.operator}` : ''}
                                {t.value ? `=${t.value}` : ''}
                                {t.effect ? ` :${t.effect}` : ''}
                              </code>
                            </div>
                          ))}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </>
      )}
    </div>
  );

  const storageTab = (
    <div className="card">
      <div className="card-title">Storage</div>
      {Object.keys(data.metastore).length === 0 ? (
        <p style={{ color: '#888' }}>(no effective metastore - manager defaults apply)</p>
      ) : (
        <table>
          <tbody>
            {data.metastore.dataPath && (
              <tr><th align="left">Data path</th><td><code>{data.metastore.dataPath}</code></td></tr>
            )}
            {data.metastore.dbName && (
              <tr><th align="left">Catalog DB</th><td><code>{data.metastore.dbName}</code></td></tr>
            )}
            {data.metastore.schemaName && (
              <tr><th align="left">Schema</th><td><code>{data.metastore.schemaName}</code></td></tr>
            )}
            {data.metastore.pgHost && (
              <tr><th align="left">Postgres</th>
                <td><code>{data.metastore.pgUser || '?'}@{data.metastore.pgHost}{data.metastore.pgPort ? `:${data.metastore.pgPort}` : ''}</code></td>
              </tr>
            )}
            {Object.entries(data.metastore)
              .filter(([k]) => !['dataPath', 'dbName', 'schemaName', 'pgHost', 'pgPort', 'pgUser', 'pgPassword'].includes(k))
              .map(([k, v]) => (
                <tr key={k}><th align="left">{k}</th><td><code>{v}</code></td></tr>
              ))}
          </tbody>
        </table>
      )}
    </div>
  );

  return (
    <>
      <header style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <h2 style={{ margin: 0 }}>
          {data.tenant} / {data.tenantDb} / {data.pool}
          {data.suspended && <span className="badge warn" style={{ marginLeft: 8 }}>Hibernated</span>}
          {data.status === 'blocked' && (
            <span className="badge bad" style={{ marginLeft: 8 }}>Blocked</span>
          )}
        </h2>
        <div style={{ display: 'flex', gap: '.5rem', flexWrap: 'nowrap', alignItems: 'center' }}>
          <button
            type="button"
            onClick={openScale}
            title="Resize this pool (per-role distribution)."
          >
            Scale
          </button>
          {data.suspended ? (
            <button type="button" onClick={handleWake}>Wake</button>
          ) : (
            <div style={{ position: 'relative' }} ref={suspendMenuRef}>
              <button
                type="button"
                onClick={() => setSuspendMenuOpen(o => !o)}
                aria-haspopup="menu"
                aria-expanded={suspendMenuOpen}
              >
                Suspend {'▾'}
              </button>
              {suspendMenuOpen && (
                <div role="menu" className="menu">
                  <button
                    type="button"
                    className="menu-item"
                    onClick={() => { setSuspendMenuOpen(false); handleHibernate(); }}
                  >
                    Hibernate
                    <span className="menu-hint">Nodes stop, reservation kept; auto-wakes on the next query.</span>
                  </button>
                  <button
                    type="button"
                    className="menu-item"
                    onClick={() => { setSuspendMenuOpen(false); handleStop(false); }}
                  >
                    Drain
                    <span className="menu-hint">Finish running queries, then stop to 0 nodes; stays down.</span>
                  </button>
                  <button
                    type="button"
                    className="menu-item"
                    onClick={() => { setSuspendMenuOpen(false); handleStop(true); }}
                  >
                    Kill
                    <span className="menu-hint">Stop immediately; outstanding queries fail; stays down.</span>
                  </button>
                </div>
              )}
            </div>
          )}
          <button
            type="button"
            className="danger"
            style={{ display: 'inline-flex', alignItems: 'center' }}
            onClick={() => void handleDelete()}
            aria-label={`Delete pool ${pool}`}
            title="Delete: permanently remove the pool and all its nodes."
          >
            <DeleteIcon />
          </button>
          {onBack
            ? <button type="button" className="link-button" onClick={onBack}>← Back to pools</button>
            : (
              <Link to={poolsPath(data.tenant)}>
                <button type="button" className="link-button">← Back to pools</button>
              </Link>
            )}
        </div>
      </header>
      {data.status === 'blocked' && (
        <div className="login-err" style={{ marginTop: 8 }}>
          This pool's nodes are not started: its database is blocked. Any node listed is a stale
          record of an earlier run. {data.statusDetail}
        </div>
      )}
      {data.status !== 'blocked' && data.statusDetail && (
        <div className="login-err" style={{ marginTop: 8 }}>{data.statusDetail}</div>
      )}
      {suspendErr && <div className="login-err" style={{ marginTop: 8 }}>{suspendErr}</div>}

      <Tabs
        tabs={[
          { id: 'nodes',       label: 'Nodes',       body: nodesTab },
          { id: 'connections', label: 'Connections', body: connectionsTab },
          { id: 'storage',     label: 'Storage',     body: storageTab },
          { id: 'placement',   label: 'Placement',   body: placementTab },
        ]}
      />

      {scaleOpen && (
        <Modal maxWidth={480} scrollBackdrop onClose={closeScale}>
            <div className="card-title">Scale {tenant}/{tenantDb}/{pool}</div>
            <p className="subtle" style={{ marginTop: 0 }}>
              Current size: {data.nodes.length}. Target: {scaleRo + scaleWo + scaleDual}.
            </p>
            {scaleErr && <p style={{ color: 'var(--bad)' }}>{scaleErr}</p>}
            <form onSubmit={submitScale}>
              <fieldset>
                <legend>Role distribution</legend>
                <div className="row" style={{ gap: 12, alignItems: 'center' }}>
                  <label>WriteOnly <input
                    type="number" min={0} step={1}
                    value={scaleWo}
                    onChange={e => setScaleWo(Math.max(0, Math.floor(Number(e.target.value) || 0)))}
                    style={{ width: 72 }} /></label>
                  <label>ReadOnly  <input
                    type="number" min={0} step={1}
                    value={scaleRo}
                    onChange={e => setScaleRo(Math.max(0, Math.floor(Number(e.target.value) || 0)))}
                    style={{ width: 72 }} /></label>
                  <label>Dual      <input
                    type="number" min={0} step={1}
                    value={scaleDual}
                    onChange={e => setScaleDual(Math.max(0, Math.floor(Number(e.target.value) || 0)))}
                    style={{ width: 72 }} /></label>
                </div>
              </fieldset>
              {scaleRo + scaleWo + scaleDual < data.nodes.length && (
                <label style={{ display: 'block', marginTop: '1rem', color: 'var(--bad)' }}>
                  <input type="checkbox" checked={scaleForce} onChange={e => setScaleForce(e.target.checked)} />
                  {' '}Force (skip graceful drain - outstanding queries fail)
                </label>
              )}
              <div className="row" style={{ display: 'flex', gap: '.5rem', marginTop: '1rem', justifyContent: 'flex-end' }}>
                <button type="button" className="cancel-button" style={{ minWidth: '7rem' }} onClick={closeScale}>Cancel</button>
                <button type="submit" style={{ minWidth: '7rem' }} disabled={scaleRo + scaleWo + scaleDual === 0}>Apply</button>
              </div>
            </form>
        </Modal>
      )}
    </>
  );
}
