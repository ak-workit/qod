import type { PatEntry } from '../api/types';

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
