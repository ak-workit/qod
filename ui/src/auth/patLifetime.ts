import type { PatCreateRequest, PatEntry } from '../api/types';
import { toolsRequest } from '../api/patTools';

/** Seconds in a day. */
export const DAY_SEC = 86400;

/** "7-day", "12-hour", "45-minute": a maximum as the console words it. */
export function limitWords(sec: number): string {
  if (sec % DAY_SEC === 0) return `${sec / DAY_SEC}-day`;
  if (sec % 3600 === 0) return `${sec / 3600}-hour`;
  return `${Math.round(sec / 60)}-minute`;
}

/** "7 days", "1 day", "12 hours", "45 minutes": a maximum as a duration, in its largest unit. */
export function limitDuration(sec: number): string {
  const [n, unit] = sec % DAY_SEC === 0 ? [sec / DAY_SEC, 'day']
    : sec % 3600 === 0 ? [sec / 3600, 'hour']
    : [Math.round(sec / 60), 'minute'];
  return `${n} ${unit}${n === 1 ? '' : 's'}`;
}

/** What ends a token, shown beside its expiry; null when its own expiry does. `maxSec` is the
 *  caller's maximum (whoami): every listed token is the caller's, so it is theirs too. */
export function limitReason(
  limitedBy: PatEntry['limitedBy'], maxSec: number | null | undefined,
): string | null {
  const len = maxSec ? `${limitWords(maxSec)} ` : '';
  switch (limitedBy) {
    case 'tenant': return `ends with the tenant's ${len}limit`;
    case 'user': return `ends with your ${len}limit`;
    case 'global': return `ends with the manager's ${len}limit`;
    default: return null;
  }
}

export type PatStatus = 'active' | 'revoked' | 'expired';

/** `expiresAt` is the effective expiry (the server's), so a token a maximum stopped reads expired. */
export function patStatus(p: PatEntry, now: Date): PatStatus {
  if (p.revoked) return 'revoked';
  if (p.expiresAt && new Date(p.expiresAt) <= now) return 'expired';
  return 'active';
}

/** Expired by a maximum, not by its own expiry: a raised maximum would bring it back. */
export function stoppedByMaximum(p: PatEntry, now: Date): boolean {
  return patStatus(p, now) === 'expired' && !!p.limitedBy && p.limitedBy !== 'token';
}

/** The actions a listed token offers: Revoke on a live token and on one a maximum stopped (making
 *  the stop final), Delete on any token that no longer works. */
export function patActions(p: PatEntry, now: Date): Array<'revoke' | 'delete'> {
  const s = patStatus(p, now);
  if (s === 'active') return ['revoke'];
  if (stoppedByMaximum(p, now)) return ['revoke', 'delete'];
  return ['delete'];
}

/** The Replace form's checkbox that revokes the old token, which shows only for a revocable one.
 *  A live token otherwise keeps working until it expires; one a maximum stopped already does not
 *  work, and revoking it means a raised maximum cannot bring it back. */
export function revokeOldLabel(p: PatEntry, now: Date): string {
  if (patStatus(p, now) === 'active') return 'Revoke the old token now (otherwise it keeps working until it expires)';
  if (stoppedByMaximum(p, now)) {
    return 'Revoke the old token now (a maximum token lifetime already stopped it; revoking makes that final)';
  }
  return 'Revoke the old token now';
}

/** A `datetime-local` value (local time, to the minute). */
export function toLocalInput(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** The latest expiry the picker offers, and its default: now plus the maximum, rounded down to
 *  the minute; '' without a maximum. */
export function latestExpiryLocal(now: Date, maxSec: number | null | undefined): string {
  return maxSec ? toLocalInput(new Date(now.getTime() + maxSec * 1000)) : '';
}

/** The confirmation a tenant value that stops tokens asks for. */
export function stopsConfirmText(stops: number, stopsCaller: boolean): string {
  const tokens = stops === 1 ? '1 token' : `${stops} tokens`;
  const yours = stopsCaller ? ', including the one you are using' : '';
  return `This stops ${tokens} now${yours}. Continue?`;
}

/** The user editor's value to send, from a field in days: undefined when unchanged or not a
 *  number of days, 0 to clear (a blank field), else seconds. */
export function userTtlUpdate(originalSec: number | null | undefined, daysText: string): number | undefined {
  const t = daysText.trim();
  const days = t === '' ? 0 : Number(t);
  if (!Number.isFinite(days) || days < 0) return undefined;
  const next = Math.round(days * DAY_SEC);
  return next === (originalSec ?? 0) ? undefined : next;
}

/** The new token's lifetime when replacing `p`: its listed expiry minus its creation, capped at the
 *  caller's maximum; the maximum when it had no expiry; null (no expiry) when neither. */
export function replaceLifetimeSec(p: PatEntry, maxSec: number | null | undefined): number | null {
  if (p.expiresAt) {
    const life = Math.round((new Date(p.expiresAt).getTime() - new Date(p.createdAt).getTime()) / 1000);
    return maxSec ? Math.min(life, maxSec) : life;
  }
  return maxSec ?? null;
}

/** The token create form's values. */
export interface PatFormValues {
  name: string;
  expiry: string;
  roles: string;
  databases: string;
  pools: string;
  // Free text, used only when the tool catalog failed to load.
  tools: string;
  // The names picked in the tool picker, across its groups.
  toolPicks: string[];
  verbCeiling: string;
  dropAdmin: boolean;
  stmtTimeoutMs: string;
  maxRows: string;
  branchOnly: boolean;
}

/** The create form filled from `p`, for Replace: every setting copied, everything editable. The
 *  tool restriction goes both into the picks and into the free-text field, which the form sends
 *  when the tool catalog failed to load, so a Replace never widens the tools. A lifetime of 0
 *  gives an expiry of `now`, which the manager refuses, never a blank one (no expiry). */
export function replaceFormValues(p: PatEntry, now: Date, maxSec: number | null | undefined): PatFormValues {
  const s = p.scope ?? {};
  const life = replaceLifetimeSec(p, maxSec);
  return {
    name: p.name,
    expiry: life != null ? toLocalInput(new Date(now.getTime() + life * 1000)) : '',
    roles: axisText(s.roles),
    databases: axisText(s.databases),
    pools: axisText(s.pools),
    tools: axisText(s.tools),
    toolPicks: s.tools ?? [],
    verbCeiling: s.verbCeiling ?? '',
    dropAdmin: !!s.dropAdmin,
    stmtTimeoutMs: s.stmtTimeoutMs != null ? String(s.stmtTimeoutMs) : '',
    maxRows: s.maxRows != null ? String(s.maxRows) : '',
    branchOnly: !!s.branchOnly,
  };
}

/** The text Replace writes into a list field for one axis of the old token. */
function axisText(values: string[] | null | undefined): string {
  return (values ?? []).join(', ');
}

function sameNames(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

/** One list axis of a create request, from its field: the free text, or the tool picks. `old` is
 *  the replaced token's axis (undefined for a plain create, where the field alone decides).
 *  A Replace never widens and never renames: a field still holding what [[replaceFormValues]]
 *  wrote for it sends the old token's array as it is, so a name holding a comma or edge spaces
 *  stays that one name and `[]` stays `[]`. An edited field is read as typed, and one left blank
 *  keeps an axis the old token reached nothing on (`[]`), since the form reads blank as
 *  unrestricted. */
export function replaceAxis(
  field: string | string[], old: string[] | null | undefined,
): string[] | undefined {
  const untouched = typeof field === 'string' ? field === axisText(old) : sameNames(field, old ?? []);
  if (untouched) return old == null ? undefined : [...old];
  const typed = typeof field === 'string' ? parseList(field) : toolsRequest(field);
  return typed ?? (old != null && old.length === 0 ? [] : undefined);
}

/** Comma-separated free text -> trimmed, non-empty array, or undefined when the field was left
 *  blank. `undefined` (an omitted key) means unrestricted on the server; sending `[]` for a blank
 *  field would instead mint a token that can reach nothing on that axis, so blank must stay
 *  omitted. */
export function parseList(raw: string): string[] | undefined {
  const items = raw.split(',').map(s => s.trim()).filter(Boolean);
  return items.length > 0 ? items : undefined;
}

/** The `pat/create` body the form sends. `replacing` is the token a Replace copies (null for a
 *  plain create); `picker` says whether the tools come from the picker or, when the tool catalog
 *  failed to load, from the free-text field. */
export function patCreateRequest(
  form: PatFormValues, replacing: PatEntry | null, picker: boolean,
): PatCreateRequest {
  // A Replace never widens nor renames (replaceAxis). For a plain create `old` is undefined and
  // the field alone decides.
  const old = replacing ? (replacing.scope ?? {}) : undefined;
  return {
    name: form.name.trim(),
    // datetime-local yields a zone-less local timestamp; send it as ISO UTC.
    expiresAt: form.expiry ? new Date(form.expiry).toISOString() : null,
    roles: replaceAxis(form.roles, old?.roles),
    databases: replaceAxis(form.databases, old?.databases),
    pools: replaceAxis(form.pools, old?.pools),
    tools: replaceAxis(picker ? form.toolPicks : form.tools, old?.tools),
    verbCeiling: form.verbCeiling ? (form.verbCeiling as NonNullable<PatCreateRequest['verbCeiling']>) : undefined,
    dropAdmin: form.dropAdmin,
    stmtTimeoutMs: form.stmtTimeoutMs ? Number(form.stmtTimeoutMs) : undefined,
    maxRows: form.maxRows ? Number(form.maxRows) : undefined,
    branchOnly: form.branchOnly || undefined,
  };
}

/** The banner's text: what of the caller's tokens needs attention; null when nothing does. */
export function tokenNoticeText(expiring: number, stopped: number): string | null {
  const parts: string[] = [];
  if (expiring > 0) parts.push(`${expiring} of your access tokens ${expiring === 1 ? 'expires' : 'expire'} soon`);
  if (stopped > 0) {
    const verb = stopped === 1 ? 'was' : 'were';
    parts.push(
      expiring > 0
        ? `${stopped} ${verb} stopped by a maximum token lifetime`
        : `${stopped} of your access tokens ${verb} stopped by a maximum token lifetime`,
    );
  }
  return parts.length === 0 ? null : `${parts.join(', and ')}.`;
}

/** How many live tokens (not revoked, not expired) were made from `id`, at any depth: revoking it
 *  revokes them too. */
export function liveDescendantCount(id: string, tokens: PatEntry[], now: Date): number {
  const children = new Map<string, PatEntry[]>();
  for (const t of tokens) {
    if (t.parentId) children.set(t.parentId, [...(children.get(t.parentId) ?? []), t]);
  }
  let count = 0;
  const stack = [id];
  while (stack.length > 0) {
    for (const c of children.get(stack.pop() as string) ?? []) {
      stack.push(c.id);
      if (!c.revoked && (!c.expiresAt || new Date(c.expiresAt) > now)) count += 1;
    }
  }
  return count;
}

/** localStorage key (owner, Q5): the banner stays dismissed in every tab until the next sign-in;
 *  sign-in and sign-out clear it. */
export const TOKEN_NOTICE_DISMISSED_KEY = 'qod.tokenNoticeDismissed';

/** `localStorage` can be missing or throw (private window, blocked site data); the banner then
 *  shows, and a dismissal holds for this page load only. */
function noticeStorage(): Storage | undefined {
  try {
    return typeof localStorage === 'undefined' ? undefined : localStorage;
  } catch {
    return undefined;
  }
}

/** Whether the banner was dismissed in this sign-in. */
export function readTokenNoticeDismissed(
  storage: Pick<Storage, 'getItem'> | undefined = noticeStorage(),
): boolean {
  try {
    return storage?.getItem(TOKEN_NOTICE_DISMISSED_KEY) === '1';
  } catch {
    return false;
  }
}

/** Records a dismissal (true), or clears it (false, at sign-in and sign-out). */
export function writeTokenNoticeDismissed(
  dismissed: boolean, storage: Pick<Storage, 'setItem' | 'removeItem'> | undefined = noticeStorage(),
): void {
  try {
    if (dismissed) storage?.setItem(TOKEN_NOTICE_DISMISSED_KEY, '1');
    else storage?.removeItem(TOKEN_NOTICE_DISMISSED_KEY);
  } catch {
    // Storage blocked: the in-memory state still applies for this page load.
  }
}
