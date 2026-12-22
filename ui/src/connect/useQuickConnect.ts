import { useEffect, useState } from 'react';
import { api, errorMessage } from '../api/client';
import type { PatEntry } from '../api/types';
import { usePatMaximum } from '../auth/usePatMaximum';
import type { ConnectCardProps } from '../components/ConnectCard';
import {
  createdEntry, loadConnectDbs, poolAfterDbChange, quickTokenRequest, selectedPool,
  selectedToken, tokenNameTaken, usableTokens, type ConnectDb,
} from './quickConnect';

/** The props of `ConnectCard` the hook fills; the page adds where it is. */
export type QuickConnectCard = Omit<ConnectCardProps, 'tenant' | 'origin' | 'clientConfig' | 'mcpOAuth'>;

export interface QuickConnectOptions {
  tenant: string;
  /** A tenant admin reads the database list, anyone else the member route. */
  admin: boolean;
}

/** Quick Connect's state: the databases and pools offered, the caller's tokens, the pick, the new
 *  token's name and access, and its creation. `card` is null until both lists are read. */
export function useQuickConnect({ tenant, admin }: QuickConnectOptions): {
  loadErr: string | null;
  card: QuickConnectCard | null;
} {
  const [dbs, setDbs] = useState<ConnectDb[] | null>(null);
  const [pats, setPats] = useState<PatEntry[] | null>(null);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [db, setDb] = useState('');
  const [pool, setPool] = useState('');
  const [tokenId, setTokenId] = useState('');
  const [name, setName] = useState('');
  const [readOnly, setReadOnly] = useState(true);
  const [token, setToken] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const patMax = usePatMaximum();

  useEffect(() => {
    let live = true;
    loadConnectDbs(admin, tenant, {
      adminDbs: tn => api.listTenantDbs(tn).then(r => r.tenantDbs),
      memberDbs: () => api.profileDatabases().then(r => r.databases),
      pools: () => api.profilePools().then(r => r.pools),
    }).then(list => {
      if (!live) return;
      setDbs(list);
      setDb(list[0]?.name ?? '');
      setPool(poolAfterDbChange(list, list[0]?.name ?? ''));
    }).catch(e => { if (live) { setDbs([]); setLoadErr(errorMessage(e)); } });
    return () => { live = false; };
  }, [admin, tenant]);

  // The caller's own tokens: the ones a tool can use are offered, and a new one's name must be none
  // of theirs. Unreadable, none is offered and the name is not checked.
  useEffect(() => {
    let live = true;
    api.listPats()
      .then(r => { if (live) setPats(r.tokens); })
      .catch(e => { if (live) { setPats([]); setLoadErr(errorMessage(e)); } });
    return () => { live = false; };
  }, []);

  async function create() {
    setErr(null);
    setToken(null);
    setBusy(true);
    try {
      const now = new Date();
      // A click before whoami answered must not ask for 90 days past a shorter maximum (the server
      // would refuse a root token so far past it): read the maximum now in that case.
      const max = patMax !== undefined
        ? patMax
        : await api.whoami().then(w => w.patMaxTtlSec ?? null).catch(() => null);
      const req = quickTokenRequest(name, db, readOnly, now, max);
      const made = await api.createPat(req);
      setToken(made.token);
      // The new token now holds this name, and is offered the next time a token is picked.
      setName('');
      setPats(ps => [createdEntry(made, req, now), ...(ps ?? [])]);
    } catch (e) {
      setErr(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  if (dbs == null || pats == null) return { loadErr, card: null };
  const thePool = selectedPool(dbs, db, pool);
  const tokens = usableTokens(pats, db, thePool, new Date());
  return {
    loadErr,
    card: {
      databases: dbs, db, pool: thePool,
      tokens, tokenId: selectedToken(tokens, tokenId),
      name, nameTaken: tokenNameTaken(name, pats), readOnly,
      token, error: err, busy,
      // The new token is scoped to the database and its access: either change needs a new one.
      onDb: n => { setDb(n); setPool(poolAfterDbChange(dbs, n)); setToken(null); setErr(null); },
      // The pool only picks the compute the setups point at: the token stays valid.
      onPool: setPool,
      // Picking a token leaves the new one: its secret, already shown, goes.
      onToken: id => { setTokenId(id); setToken(null); setErr(null); },
      onName: setName,
      onReadOnly: ro => { setReadOnly(ro); setToken(null); setErr(null); },
      onCreate: () => { void create(); },
    },
  };
}
