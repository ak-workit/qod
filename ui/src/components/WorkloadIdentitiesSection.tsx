import { useCallback, useEffect, useState } from 'react';
import { api, errorMessage } from '../api/client';
import type { UserResponse, WorkloadCheckResponse, WorkloadDefaults, WorkloadIssuer, WorkloadMapping } from '../api/types';
import {
  audienceNote,
  azureAudienceNote,
  checkLine,
  issuerConfigText,
  issuerCreateRequest,
  issuerFormReady,
  issuerPresets,
  mappableUsers,
  mayCarryProofs,
  subjectHint,
  type IssuerForm,
} from '../api/workloadIdentity';
import { DeleteIcon } from './Icons';
import { Modal } from './Modal';

/** The issuer form's fields that depend on its kind: the Entra tenant for azure, the regions for
  * aws, and for gcp, whose config is empty, a note. */
export function IssuerKindFields({ form, onChange }: { form: IssuerForm; onChange: (form: IssuerForm) => void }) {
  return (
    <>
      {form.kind === 'azure' && (
        <label>
          Entra tenant id
          <input
            value={form.entraTenantId}
            onChange={ev => onChange({ ...form, entraTenantId: ev.target.value })}
            placeholder="the directory (tenant) id, a GUID"
          />
        </label>
      )}
      {form.kind === 'aws' && (
        <label>
          Regions
          <input value={form.regions} onChange={ev => onChange({ ...form, regions: ev.target.value })} placeholder="us-east-1, eu-west-3" />
        </label>
      )}
      {form.kind === 'gcp' && (
        <p className="subtle">
          A Google Cloud issuer accepts ID tokens Google signs for the issuer's audience; map each service
          account by its unique id. A tenant holds one.
        </p>
      )}
    </>
  );
}

/** Workload identities of one tenant (`/t/:tenant/workload-identities`): the cloud accounts it
  * trusts (issuers), which cloud identity signs in as which tenant user (mappings), and a check
  * that says what a proof resolves to. A workload then connects over ADBC with no password
  * (examples/python/WORKLOAD_IDENTITY.md). */
export function WorkloadIdentitiesSection({ tenant }: { tenant: string }) {
  const [issuers, setIssuers] = useState<WorkloadIssuer[] | null>(null);
  const [defaults, setDefaults] = useState<WorkloadDefaults | null>(null);
  const [mappings, setMappings] = useState<WorkloadMapping[] | null>(null);
  const [users, setUsers] = useState<UserResponse[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [issuerForm, setIssuerForm] = useState<IssuerForm | null>(null);
  const [mappingForm, setMappingForm] = useState<{ issuer: string; subject: string; user: string } | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  // The proof signs in until it expires: it lives in this state only, goes out in the check's
  // request body only, and the field is cleared once the check answers.
  const [proof, setProof] = useState('');
  const [checking, setChecking] = useState(false);
  const [checked, setChecked] = useState<WorkloadCheckResponse | null>(null);
  const [checkError, setCheckError] = useState<string | null>(null);
  // A console on plain HTTP off this host would send a pasted proof across the network in the
  // clear: the card then takes none.
  const proofsTravelSafely = mayCarryProofs(window.location.href);

  const reload = useCallback(async () => {
    try {
      const [is, ms, us] = await Promise.all([
        api.listWorkloadIssuers(tenant),
        api.listWorkloadMappings(tenant),
        api.listUsers(tenant),
      ]);
      setIssuers(is.issuers);
      setDefaults(is.defaults);
      setMappings(ms.mappings);
      setUsers(mappableUsers(us.users));
      setError(null);
    } catch (e) {
      setError(errorMessage(e));
    }
  }, [tenant]);

  useEffect(() => { void reload(); }, [reload]);

  function closeForms() {
    setIssuerForm(null);
    setMappingForm(null);
    setFormError(null);
  }

  async function addIssuer(ev: React.FormEvent) {
    ev.preventDefault();
    if (!issuerForm) return;
    try {
      await api.createWorkloadIssuer(issuerCreateRequest(tenant, issuerForm));
      closeForms();
      await reload();
    } catch (e) {
      setFormError(errorMessage(e));
    }
  }

  async function removeIssuer(i: WorkloadIssuer) {
    if (!window.confirm(`Remove ${i.name} and every mapping under it? Their sessions end at their next statement.`)) return;
    try {
      await api.deleteWorkloadIssuer(tenant, i.name);
      await reload();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function addMapping(ev: React.FormEvent) {
    ev.preventDefault();
    if (!mappingForm) return;
    try {
      await api.createWorkloadMapping({ tenant, ...mappingForm, subject: mappingForm.subject.trim() });
      closeForms();
      await reload();
    } catch (e) {
      setFormError(errorMessage(e));
    }
  }

  async function removeMapping(m: WorkloadMapping) {
    if (!window.confirm(`Remove the mapping of ${m.subject}? Its sessions end at their next statement.`)) return;
    try {
      await api.deleteWorkloadMapping(tenant, m.issuer, m.subject);
      await reload();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function check(ev: React.FormEvent) {
    ev.preventDefault();
    if (checking || !proofsTravelSafely) return;
    // An earlier answer or error describes another proof: never leave it beside this one's.
    setChecked(null);
    setCheckError(null);
    setChecking(true);
    try {
      setChecked(await api.checkWorkloadProof(tenant, proof.trim()));
    } catch (e) {
      setCheckError(errorMessage(e));
    } finally {
      // The field stays disabled while the check runs, so this never erases a newly typed proof.
      setProof('');
      setChecking(false);
    }
  }

  const hint = mappingForm ? subjectHint(issuers?.find(i => i.name === mappingForm.issuer)) : null;

  return (
    <>
      {defaults && !defaults.enabled && (
        <div className="login-err">
          Workload identity is off on this deployment (QOD_WORKLOAD_IDENTITY_ENABLED=false): no proof signs in.
        </div>
      )}
      {error && <div className="login-err">Error: {error}</div>}

      <div className="card">
        <div className="row" style={{ justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem' }}>
          <div className="card-title" style={{ margin: 0 }}>Issuers</div>
          {defaults && !issuerForm && (
            <button onClick={() => setIssuerForm(issuerPresets(defaults)[0].form)}>Add issuer</button>
          )}
        </div>
        <p className="subtle">
          The cloud accounts this tenant trusts: for AWS, the regions whose STS may vouch for a caller; for Azure, the
          Entra tenant whose tokens it accepts; for Google Cloud, Google-signed ID tokens, the mappings naming which
          service accounts sign in.
        </p>
        {issuers === null
          ? <div className="loading">Loading...</div>
          : issuers.length === 0
            ? <p className="subtle">No issuer.</p>
            : (
              <table>
                <thead>
                  <tr>
                    <th style={{ textAlign: 'left' }}>Name</th>
                    <th style={{ textAlign: 'left' }}>Kind</th>
                    <th style={{ textAlign: 'left' }}>Trusts</th>
                    <th style={{ textAlign: 'left' }}>Audience</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {issuers.map(i => (
                    <tr key={i.name}>
                      <td>{i.name}</td>
                      <td>{i.kind}</td>
                      <td><code>{issuerConfigText(i)}</code></td>
                      <td>
                        {i.effectiveAudience ? <code>{i.effectiveAudience}</code> : null}
                        {audienceNote(i) && <div className="login-err">{audienceNote(i)}</div>}
                      </td>
                      <td>
                        <button className="icon-btn" title="Remove" aria-label={`Remove ${i.name}`} onClick={() => { void removeIssuer(i); }}>
                          <DeleteIcon />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
      </div>

      <div className="card">
        <div className="row" style={{ justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem' }}>
          <div className="card-title" style={{ margin: 0 }}>Mappings</div>
          {issuers && issuers.length > 0 && !mappingForm && (
            <button onClick={() => setMappingForm({ issuer: issuers[0].name, subject: '', user: users[0]?.username ?? '' })}>
              Add mapping
            </button>
          )}
        </div>
        <p className="subtle">Which cloud identity signs in as which user. The user's roles and pool grants apply as for a password sign-in.</p>
        {mappings === null
          ? <div className="loading">Loading...</div>
          : mappings.length === 0
            ? <p className="subtle">No mapping.</p>
            : (
              <table>
                <thead>
                  <tr>
                    <th style={{ textAlign: 'left' }}>Issuer</th>
                    <th style={{ textAlign: 'left' }}>Identity</th>
                    <th style={{ textAlign: 'left' }}>User</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {mappings.map(m => (
                    <tr key={m.id}>
                      <td>{m.issuer}</td>
                      <td><code>{m.subject}</code></td>
                      <td>{m.user}</td>
                      <td>
                        <button className="icon-btn" title="Remove" aria-label={`Remove ${m.subject}`} onClick={() => { void removeMapping(m); }}>
                          <DeleteIcon />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
      </div>

      <div className="card">
        <div className="card-title">Check a proof</div>
        <p className="subtle">
          Paste a proof (the <code>Bearer qod_wi_v1_...</code> value a workload sends, which{' '}
          <code>qod_cli.workload.authorization</code> makes) to see which user it signs in as, or why it is refused.
          Nothing opens and the proof is not kept. On the workload itself,{' '}
          <code>qod tenant workload check {tenant} --workload aws</code> (or{' '}
          <code>--workload gcp</code> where a service account's credentials are, or{' '}
          <code>--workload azure --audience &lt;the issuer's audience&gt;</code> for an Azure workload) checks one
          without pasting it.
        </p>
        {!proofsTravelSafely && (
          <div className="login-err">
            This console is open over plain HTTP: a proof pasted here would cross the network in the clear, and it
            signs in as its user until it expires. Open the console over HTTPS to check a proof here, or run the{' '}
            <code>qod</code> command above with an <code>https://</code> manager URL.
          </div>
        )}
        {proofsTravelSafely && (
          <form onSubmit={check}>
            <textarea
              value={proof}
              onChange={ev => setProof(ev.target.value)}
              rows={3}
              placeholder="qod_wi_v1_aws_... or qod_wi_v1_jwt_..."
              autoComplete="off"
              spellCheck={false}
              disabled={checking}
            />
            <div className="row" style={{ gap: 8, marginTop: '0.5rem' }}>
              <button type="submit" disabled={checking || proof.trim() === ''}>{checking ? 'Checking...' : 'Check'}</button>
            </div>
          </form>
        )}
        {checked && <p className={checked.ok ? 'subtle' : 'login-err'}>{checkLine(checked)}</p>}
        {checkError && <div className="login-err">Error: {checkError}</div>}
      </div>

      {issuerForm && defaults && (
        <Modal maxWidth={560} onClose={closeForms}>
          <div className="card-title">Add an issuer</div>
          <form onSubmit={addIssuer}>
            <label>
              Start from
              <select onChange={ev => setIssuerForm(issuerPresets(defaults)[Number(ev.target.value)].form)}>
                {issuerPresets(defaults).map((p, n) => <option key={n} value={n}>{p.label}</option>)}
              </select>
            </label>
            <label>
              Name
              <input value={issuerForm.name} onChange={ev => setIssuerForm({ ...issuerForm, name: ev.target.value })} autoFocus />
            </label>
            <IssuerKindFields form={issuerForm} onChange={setIssuerForm} />
            <label>
              Audience
              <input
                value={issuerForm.audience}
                onChange={ev => setIssuerForm({ ...issuerForm, audience: ev.target.value })}
                placeholder={
                  issuerForm.kind === 'azure'
                    ? 'the App ID URI (api://...) or client id of the app registration'
                    : (defaults.audience ?? 'required: the deployment sets none')
                }
              />
            </label>
            {issuerForm.kind === 'azure' && <p className="subtle">{azureAudienceNote(defaults.audience)}</p>}
            {formError && <div className="login-err">Error: {formError}</div>}
            <div className="row" style={{ gap: 8, marginTop: '1rem', justifyContent: 'flex-end' }}>
              <button type="button" className="cancel-button" style={{ minWidth: '7rem' }} onClick={closeForms}>Cancel</button>
              <button type="submit" style={{ minWidth: '7rem' }} disabled={!issuerFormReady(issuerForm)}>Add</button>
            </div>
          </form>
        </Modal>
      )}

      {mappingForm && issuers && (
        <Modal maxWidth={560} onClose={closeForms}>
          <div className="card-title">Add a mapping</div>
          <form onSubmit={addMapping}>
            <label>
              Issuer
              <select value={mappingForm.issuer} onChange={ev => setMappingForm({ ...mappingForm, issuer: ev.target.value })}>
                {issuers.map(i => <option key={i.name} value={i.name}>{i.name}</option>)}
              </select>
            </label>
            <label>
              Identity
              <input value={mappingForm.subject} onChange={ev => setMappingForm({ ...mappingForm, subject: ev.target.value })} autoFocus />
            </label>
            {hint && (
              <p className="subtle">
                {hint.where}, for example <code>{hint.example}</code>.
              </p>
            )}
            {users.length === 0
              ? <p className="subtle">No user in this tenant.</p>
              : (
                <label>
                  User
                  <select value={mappingForm.user} onChange={ev => setMappingForm({ ...mappingForm, user: ev.target.value })}>
                    {users.map(u => <option key={u.id} value={u.username}>{u.username}</option>)}
                  </select>
                </label>
              )}
            {formError && <div className="login-err">Error: {formError}</div>}
            <div className="row" style={{ gap: 8, marginTop: '1rem', justifyContent: 'flex-end' }}>
              <button type="button" className="cancel-button" style={{ minWidth: '7rem' }} onClick={closeForms}>Cancel</button>
              <button type="submit" style={{ minWidth: '7rem' }} disabled={!mappingForm.subject.trim() || !mappingForm.user}>Add</button>
            </div>
          </form>
        </Modal>
      )}
    </>
  );
}
