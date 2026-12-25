import { createContext, useContext, useEffect, useState, ReactNode } from 'react';
import { ApiError, api } from '../api/client';
import type { ClientConfigResponse, ConsoleLinkView, PatNoticeEntry, WhoamiResponse } from '../api/types';
import { parseScope } from '../nav/scope';
import { ACTIVITY_EVENTS, onReportedActivity, startIdleSession } from './idleSession';
import { probeSession } from './probeSession';
import { ssoStartUrl } from './ssoStart';
import { readTokenNoticeDismissed, writeTokenNoticeDismissed } from './patLifetime';

interface AuthState {
  username: string | null;
  role: string | null;
  tenant: string | null;
  superuser: boolean;
  manageableTenants: string[];
  staff: boolean;
  permissions: string[];
  loading: boolean;
  // "db" = password form login; "oidc" = IdP redirect flow.
  identitySource: 'db' | 'oidc';
  // Human-readable IdP label, e.g. "Keycloak" or "Google". Empty string when db mode.
  ssoProviderName: string;
  // Mirrors ClientConfigResponse.telemetryEnabled; gates the History/Usage/Audit surfaces.
  telemetryEnabled: boolean;
  // Mirrors ClientConfigResponse.starlakeUrl; null/undefined = integration off
  // and the UI hides the "Workbench" nav entry. Set = base URL to redirect to.
  starlakeUrl: string | null;
  // Mirrors ClientConfigResponse.fleetEnabled; gates the Fleet servers nav entry.
  fleetEnabled: boolean;
  // Mirrors ClientConfigResponse.consoleLinks: the modules' sidebar links, every audience.
  consoleLinks: ConsoleLinkView[];
  // The client config loaded at startup (FlightSQL endpoint etc.); null until loaded.
  clientConfig: ClientConfigResponse | null;
  // True once the server ended the session (the idle timeout, or its account changed), until the
  // next sign-in: the login form says why it is back.
  sessionEnded: boolean;
  // The caller's tokens worth a warning (whoami); empty while signed out.
  expiringTokens: PatNoticeEntry[];
  stoppedTokens: PatNoticeEntry[];
  // The expiry banner was dismissed in this sign-in.
  tokenNoticeDismissed: boolean;
  dismissTokenNotice: () => void;
  // Reads the two lists again (whoami), mcpOAuth with them, after the caller created, revoked or
  // deleted a token; keeps them as they are when whoami fails.
  refreshTokenNotices: () => Promise<void>;
  // Whether the caller's tenant lets chat clients sign in to MCP with OAuth (whoami's mcpOAuth):
  // false when it turned it off; null while signed out and when whoami named no answer (no tenant,
  // a manager that does not offer it, or one that could not read it). Display only.
  mcpOAuth: boolean | null;
  // Reads it again (whoami), the token lists with it; keeps it as it is when whoami fails.
  refreshMcpOAuth: () => Promise<void>;
  login: (username: string, password: string, tenant?: string) => Promise<void>;
  logout: () => Promise<void>;
  // Redirect the browser to the OIDC start endpoint (oidc mode only).
  ssoLogin: (tenant?: string) => void;
}

const AuthContext = createContext<AuthState | null>(null);

// The tenant to use for login-mode resolution and SSO start: `?tenant=` wins; otherwise the
// tenant of a scoped path (/ui/t/<tenant>/...), so a session-expiry reload or a direct hit on a
// scoped page resolves (and, for SSO, starts) that tenant's own identity provider rather than
// the system one.
function loginTenantFromUrl(): string | undefined {
  const fromQuery = new URLSearchParams(window.location.search).get('tenant');
  if (fromQuery) return fromQuery;
  const pathScope = parseScope(window.location.pathname.replace(/^\/ui/, ''))?.scope;
  return pathScope?.kind === 'tenant' ? pathScope.tenant : undefined;
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [username, setUsername] = useState<string | null>(null);
  const [role, setRole]         = useState<string | null>(null);
  const [tenant, setTenant]     = useState<string | null>(null);
  const [superuser, setSuperuser]                   = useState<boolean>(false);
  const [manageableTenants, setManageableTenants]   = useState<string[]>([]);
  const [staff, setStaff]     = useState<boolean>(false);
  const [permissions, setPermissions] = useState<string[]>([]);
  const [loading, setLoading]   = useState(true);
  const [identitySource, setIdentitySource] = useState<'db' | 'oidc'>('db');
  const [ssoProviderName, setSsoProviderName] = useState<string>('');
  const [telemetryEnabled, setTelemetryEnabled] = useState(false);
  const [starlakeUrl, setStarlakeUrl] = useState<string | null>(null);
  const [fleetEnabled, setFleetEnabled] = useState(false);
  const [consoleLinks, setConsoleLinks] = useState<ConsoleLinkView[]>([]);
  const [clientConfig, setClientConfig] = useState<ClientConfigResponse | null>(null);
  // Seconds the session had left when this page learned of it (whoami); null while signed out or
  // for a session the server names no deadline for. The idle watcher below starts from it.
  const [expiresInSec, setExpiresInSec] = useState<number | null>(null);
  const [sessionEnded, setSessionEnded] = useState(false);
  const [expiringTokens, setExpiringTokens] = useState<PatNoticeEntry[]>([]);
  const [stoppedTokens, setStoppedTokens] = useState<PatNoticeEntry[]>([]);
  const [mcpOAuth, setMcpOAuth] = useState<boolean | null>(null);
  // localStorage, not sessionStorage (owner, Q5): a dismissal holds in every tab until the next
  // sign-in, which clears it, as does a sign-out.
  const [tokenNoticeDismissed, setTokenNoticeDismissed] = useState(() => readTokenNoticeDismissed());

  // One whoami answer feeds both: the token notices and the tenant's choice on chat clients'
  // OAuth sign-in (whoami's `mcpOAuth`).
  function applyWhoamiNotices(w: WhoamiResponse) {
    setExpiringTokens(w.expiringTokens ?? []);
    setStoppedTokens(w.stoppedTokens ?? []);
    setMcpOAuth(w.mcpOAuth ?? null);
  }

  function clearTokenNoticeDismissal() {
    writeTokenNoticeDismissed(false);
    setTokenNoticeDismissed(false);
  }

  function dismissTokenNotice() {
    writeTokenNoticeDismissed(true);
    setTokenNoticeDismissed(true);
  }

  async function refreshTokenNotices() {
    try {
      applyWhoamiNotices(await api.whoami());
    } catch {
      /* best effort: the notices and the tenant's choice are kept as they were */
    }
  }

  // The same answer: whoami is read again whichever of the two changed.
  const refreshMcpOAuth = refreshTokenNotices;

  function clearIdentity() {
    setUsername(null);
    setRole(null);
    setTenant(null);
    setSuperuser(false);
    setManageableTenants([]);
    setStaff(false);
    setPermissions([]);
    setExpiresInSec(null);
    setExpiringTokens([]);
    setStoppedTokens([]);
    setMcpOAuth(null);
    clearTokenNoticeDismissal();
  }

  // The idle timeout: renew the session cookie while the user is active, sign out once the server
  // says the session ended (auth/idleSession.ts). Restarted at each sign-in.
  useEffect(() => {
    if (!username || expiresInSec === null) return;
    const session = startIdleSession(expiresInSec, {
      now: () => Date.now(),
      refresh: async () => (await api.refresh()).expiresInSec,
      secondsLeft: async () => (await api.whoami()).expiresInSec ?? null,
      isGone: e => e instanceof ApiError && e.status === 401,
      onExpired: () => { clearIdentity(); setSessionEnded(true); },
      setTimer: (fn, ms) => window.setTimeout(fn, ms),
      clearTimer: h => window.clearTimeout(h as number),
    });
    const onActivity = () => session.activity();
    const onVisible = () => { if (document.visibilityState === 'visible') session.resumed(); };
    const opts = { capture: true, passive: true };
    ACTIVITY_EVENTS.forEach(e => window.addEventListener(e, onActivity, opts));
    document.addEventListener('visibilitychange', onVisible);
    window.addEventListener('focus', onVisible);
    const unsubscribe = onReportedActivity(onActivity);
    return () => {
      ACTIVITY_EVENTS.forEach(e => window.removeEventListener(e, onActivity, opts));
      document.removeEventListener('visibilitychange', onVisible);
      window.removeEventListener('focus', onVisible);
      unsubscribe();
      session.stop();
    };
  }, [username, expiresInSec]);

  // On mount:
  //   1. Read the client config (open endpoint, no token).
  //   2. Resolve the per-tenant login mode from the URL's ?tenant= via
  //      /api/auth/mode (db -> password form, oidc -> SSO redirect). The bare
  //      /ui/ (no tenant) resolves to the manager-wide system mode.
  //   3. Resume any existing session via /api/auth/whoami; on 401 fall through
  //      to whichever login screen the resolved mode dictates.
  // There is no anonymous mode: a manager nobody can sign in to refuses to boot.
  useEffect(() => {
    (async () => {
      let cfg;
      try {
        cfg = await api.clientConfig();
      } catch {
        // Network failure or 5xx - fall back to the login screen so the
        // user gets a clear error rather than a silent skip.
        setLoading(false);
        return;
      }
      setClientConfig(cfg);
      setSsoProviderName(cfg.ssoProviderName ?? '');
      setTelemetryEnabled(cfg.telemetryEnabled !== false);
      setStarlakeUrl(cfg.starlakeUrl ?? null);
      setFleetEnabled(cfg.fleetEnabled === true);
      setConsoleLinks(cfg.consoleLinks ?? []);
      // Resolve the login mode for the tenant in the URL BEFORE deciding what
      // to render, so the gate does not flash the password form then swap to
      // the SSO redirect (or vice versa).
      // ?tenant= wins; otherwise the tenant in a scoped path (/ui/t/<tenant>/...), so a
      // session-expiry reload on a scoped page keeps that tenant's login mode.
      const urlTenant = loginTenantFromUrl();
      try {
        const m = await api.authMode(urlTenant);
        setIdentitySource(m.mode);
        if (m.ssoProviderName) setSsoProviderName(m.ssoProviderName);
      } catch {
        setIdentitySource('db'); // safe fallback: show the password form
      }
      // No client-side session token to consult: the qod_session cookie is
      // HttpOnly. Always ask whoami -- the browser auto-attaches the cookie if
      // there is one. 401 = no live session, fall through to the login screen.
      try {
        const w = await probeSession(() => api.whoami());
        setUsername(w.username);
        setRole(w.role);
        setTenant(w.tenant ?? null);
        setSuperuser(w.superuser ?? false);
        setManageableTenants(w.manageableTenants ?? []);
        setStaff(w.staff ?? false);
        setPermissions(w.permissions ?? []);
        setExpiresInSec(w.expiresInSec ?? null);
        applyWhoamiNotices(w);
      } catch {
        // No live session; render login. The next session is a new sign-in, so a dismissal of
        // the expiry banner ends here: an SSO sign-in comes back through this probe, not login().
        clearTokenNoticeDismissal();
      } finally {
        setLoading(false);
      }
    })();
  }, []);

  async function login(u: string, p: string, t?: string) {
    // Server sets the HttpOnly qod_session cookie on a successful response;
    // the JS-visible `token` field in the body is for CLI callers, not us.
    const r = await api.login({ username: u, password: p, tenant: t?.trim() || undefined });
    setSessionEnded(false);
    clearTokenNoticeDismissal();
    setUsername(r.username);
    setTenant(r.tenant ?? null);
    setSuperuser(r.superuser ?? false);
    setManageableTenants(r.manageableTenants ?? []);
    // /login returns the coarse `admin` gate (false for a tenant-scoped
    // regular user) but not the descriptive role label, and its `tenant` field
    // is always null. Re-seed the whole identity from /whoami so the
    // in-memory state matches what a page reload would produce - Profile's
    // change-password call sends `tenant`, and a null there resolves to the
    // superuser row and 401s a tenant-scoped user. Fall back to the coarse
    // gate if whoami is unreachable for some reason.
    try {
      const w = await api.whoami();
      setRole(w.role);
      setTenant(w.tenant ?? null);
      setSuperuser(w.superuser ?? false);
      setManageableTenants(w.manageableTenants ?? []);
      setStaff(w.staff ?? false);
      setPermissions(w.permissions ?? []);
      setExpiresInSec(w.expiresInSec ?? null);
      applyWhoamiNotices(w);
    } catch {
      setRole(r.admin === false ? 'user' : 'admin');
    }
  }

  function ssoLogin(tenant?: string) {
    // An explicit tenant argument wins; otherwise fall back to the same URL-derived tenant used
    // for login-mode resolution, so reloading a scoped tenant page starts that tenant's own IdP
    // instead of the system one. The page the browser is on rides along as `returnTo`, so the
    // sign-in comes back to it rather than to the landing page.
    const t = tenant ?? loginTenantFromUrl();
    window.location.href = ssoStartUrl(t, window.location.pathname, window.location.search);
  }

  function ssoLogout() {
    window.location.href = '/api/auth/oidc/logout';
  }

  async function logout() {
    // A sign-out ends the banner's dismissal, in both modes (the OIDC one leaves the page).
    clearTokenNoticeDismissal();
    // OIDC mode: redirect to the IdP logout endpoint; the server clears the
    // session cookie there.
    if (identitySource === 'oidc') { ssoLogout(); return; }
    // Password mode: server-side clear the qod_session cookie + denylist the
    // jti for the remaining lifetime. JS can't clear an HttpOnly cookie,
    // so this hop is required.
    try { await api.logout(); } catch { /* best effort */ }
    clearIdentity();
  }

  return (
    <AuthContext.Provider value={{ username, role, tenant, superuser, manageableTenants, staff, permissions, loading, identitySource, ssoProviderName, telemetryEnabled, starlakeUrl, fleetEnabled, consoleLinks, clientConfig, sessionEnded, expiringTokens, stoppedTokens, tokenNoticeDismissed, dismissTokenNotice, refreshTokenNotices, mcpOAuth, refreshMcpOAuth, login, logout, ssoLogin }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside <AuthProvider>');
  return ctx;
}
