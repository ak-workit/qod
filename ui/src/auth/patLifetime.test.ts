import { describe, expect, it } from 'vitest';
import type { PatEntry } from '../api/types';
import {
  DAY_SEC, TOKEN_NOTICE_DISMISSED_KEY, latestExpiryLocal, limitDuration, limitReason, limitWords, liveDescendantCount,
  patActions, patCreateRequest, patStatus, readTokenNoticeDismissed, replaceAxis, replaceFormValues, replaceLifetimeSec,
  revokeOldLabel, stoppedByMaximum,
  stopsConfirmText, toLocalInput, tokenNoticeText, userTtlUpdate, writeTokenNoticeDismissed,
} from './patLifetime';

const now = new Date(2026, 11, 17, 10, 30, 45);
const entry = (over: Partial<PatEntry>): PatEntry =>
  ({ id: 'p', name: 'n', createdAt: '2026-12-01T00:00:00Z', revoked: false, ...over });

describe('limitWords', () => {
  it('words a maximum in its largest unit', () => {
    expect(limitWords(604800)).toBe('7-day');
    expect(limitWords(43200)).toBe('12-hour');
    expect(limitWords(2700)).toBe('45-minute');
  });
});

describe('limitDuration', () => {
  it('words a maximum as a duration in its largest unit', () => {
    expect(limitDuration(604800)).toBe('7 days');
    expect(limitDuration(86400)).toBe('1 day');
    expect(limitDuration(43200)).toBe('12 hours');
    expect(limitDuration(3600)).toBe('1 hour');
    expect(limitDuration(2700)).toBe('45 minutes');
  });
});

describe('limitReason', () => {
  it('names what ends a token', () => {
    expect(limitReason('tenant', 604800)).toBe("ends with the tenant's 7-day limit");
    expect(limitReason('user', 7776000)).toBe('ends with your 90-day limit');
    expect(limitReason('global', 2592000)).toBe("ends with the manager's 30-day limit");
    expect(limitReason('tenant', null)).toBe("ends with the tenant's limit");
  });
  it('says nothing when the token\'s own expiry ends it', () => {
    expect(limitReason('token', 604800)).toBeNull();
    expect(limitReason(undefined, 604800)).toBeNull();
  });
});

describe('patStatus and patActions', () => {
  const past = '2026-12-10T00:00:00Z';
  it('lists a token a maximum ended as expired, with Revoke and Delete', () => {
    // Revoke makes the stop final: a raised maximum would bring the token back.
    const p = entry({ expiresAt: past, limitedBy: 'tenant' });
    expect(patStatus(p, now)).toBe('expired');
    expect(stoppedByMaximum(p, now)).toBe(true);
    expect(patActions(p, now)).toEqual(['revoke', 'delete']);
  });
  it('offers only Delete on a token past its own expiry', () => {
    const p = entry({ expiresAt: past, limitedBy: 'token' });
    expect(patStatus(p, now)).toBe('expired');
    expect(stoppedByMaximum(p, now)).toBe(false);
    expect(patActions(p, now)).toEqual(['delete']);
  });
  it('keeps revoked and active as before', () => {
    const revoked = entry({ revoked: true, expiresAt: past, limitedBy: 'tenant' });
    expect(patStatus(revoked, now)).toBe('revoked');
    expect(patActions(revoked, now)).toEqual(['delete']);
    const live = entry({ expiresAt: '2027-01-01T00:00:00Z', limitedBy: 'tenant' });
    expect(patStatus(live, now)).toBe('active');
    expect(patActions(live, now)).toEqual(['revoke']);
    expect(patStatus(entry({}), now)).toBe('active');
  });
});

describe('revokeOldLabel', () => {
  it('keeps the live token wording as the docs show it', () => {
    expect(revokeOldLabel(entry({ expiresAt: '2027-01-01T00:00:00Z' }), now))
      .toBe('Revoke the old token now (otherwise it keeps working until it expires)');
    expect(revokeOldLabel(entry({ expiresAt: null }), now))
      .toBe('Revoke the old token now (otherwise it keeps working until it expires)');
  });
  it('says a maximum already stopped a token past its effective expiry', () => {
    const stopped = entry({ expiresAt: '2026-12-10T00:00:00Z', limitedBy: 'tenant' });
    expect(revokeOldLabel(stopped, now))
      .toBe('Revoke the old token now (a maximum token lifetime already stopped it; revoking makes that final)');
    expect(revokeOldLabel(entry({ expiresAt: '2026-12-10T00:00:00Z', limitedBy: 'token' }), now))
      .toBe('Revoke the old token now');
  });
});

describe('the picker bound', () => {
  it('is now plus the maximum, to the minute, as a datetime-local value', () => {
    expect(toLocalInput(now)).toBe('2026-12-17T10:30');
    expect(latestExpiryLocal(now, 604800)).toBe('2026-12-24T10:30');
  });
  it('is empty without a maximum', () => {
    expect(latestExpiryLocal(now, null)).toBe('');
    expect(latestExpiryLocal(now, undefined)).toBe('');
  });
});

describe('stopsConfirmText', () => {
  it('counts the tokens and names the caller\'s own', () => {
    expect(stopsConfirmText(3, false)).toBe('This stops 3 tokens now. Continue?');
    expect(stopsConfirmText(1, true)).toBe('This stops 1 token now, including the one you are using. Continue?');
  });
});

describe('userTtlUpdate', () => {
  it('sends nothing when unchanged', () => {
    expect(userTtlUpdate(7776000, '90')).toBeUndefined();
    expect(userTtlUpdate(null, '')).toBeUndefined();
  });
  it('sends seconds, and 0 to clear', () => {
    expect(userTtlUpdate(null, '30')).toBe(2592000);
    expect(userTtlUpdate(7776000, '')).toBe(0);
  });
  it('takes a sub-day maximum as a fraction of a day', () => {
    // A 12-hour maximum opens the form as "0.5" (seconds / DAY_SEC): saving it unchanged sends
    // nothing, and typing it sends the seconds.
    expect(String(43200 / 86400)).toBe('0.5');
    expect(userTtlUpdate(43200, '0.5')).toBeUndefined();
    expect(userTtlUpdate(null, '0.5')).toBe(43200);
    expect(userTtlUpdate(7776000, '0.25')).toBe(21600);
  });
  it('sends nothing for a value that is not a number of days', () => {
    expect(userTtlUpdate(null, '-1')).toBeUndefined();
    expect(userTtlUpdate(null, 'x')).toBeUndefined();
  });
});

describe('replace', () => {
  const base: PatEntry = {
    id: 'pat-1', name: 'etl', createdAt: '2026-12-10T12:00:00Z', expiresAt: '2026-12-17T12:00:00Z',
    revoked: false,
    scope: {
      roles: ['reader'], databases: ['sales'], pools: null, tools: ['run_sql', 'rest'],
      verbCeiling: 'RO', dropAdmin: true, stmtTimeoutMs: 5000, maxRows: 100, branchOnly: true,
    },
  };
  const now = new Date('2026-12-17T12:00:00Z');

  it('keeps the old lifetime, capped at the maximum, or takes the maximum without an expiry', () => {
    expect(replaceLifetimeSec(base, null)).toBe(7 * DAY_SEC);
    expect(replaceLifetimeSec(base, 3 * DAY_SEC)).toBe(3 * DAY_SEC);
    expect(replaceLifetimeSec({ ...base, expiresAt: null }, DAY_SEC)).toBe(DAY_SEC);
    expect(replaceLifetimeSec({ ...base, expiresAt: null }, null)).toBeNull();
  });

  it('fills the form from every setting of the token', () => {
    const v = replaceFormValues(base, now, null);
    expect(v.name).toBe('etl');
    expect(v.expiry).toBe(toLocalInput(new Date(now.getTime() + 7 * DAY_SEC * 1000)));
    expect(v.roles).toBe('reader');
    expect(v.databases).toBe('sales');
    expect(v.pools).toBe('');
    expect(v.toolPicks).toEqual(['run_sql', 'rest']);
    expect(v.tools).toBe('run_sql, rest');
    expect(v.verbCeiling).toBe('RO');
    expect(v.dropAdmin).toBe(true);
    expect(v.stmtTimeoutMs).toBe('5000');
    expect(v.maxRows).toBe('100');
    expect(v.branchOnly).toBe(true);
    expect(replaceFormValues({ ...base, expiresAt: null }, now, null).expiry).toBe('');
  });

  it('gives a lifetime of 0 an expiry of now, never a blank one (no expiry)', () => {
    // The manager refuses an expiry of now; a blank field would mint a token that never expires.
    const zero = { ...base, expiresAt: base.createdAt };
    expect(replaceLifetimeSec(zero, null)).toBe(0);
    expect(replaceFormValues(zero, now, null).expiry).toBe(toLocalInput(now));
  });

  it('copies an unrestricted or empty token as an unrestricted form', () => {
    const v = replaceFormValues({ ...base, scope: null }, now, null);
    expect([v.roles, v.databases, v.pools, v.tools, v.verbCeiling, v.stmtTimeoutMs, v.maxRows]).toEqual(
      ['', '', '', '', '', '', ''],
    );
    expect(v.toolPicks).toEqual([]);
    expect(v.dropAdmin).toBe(false);
    expect(v.branchOnly).toBe(false);
  });
});

describe('the Replace round trip', () => {
  const now = new Date('2026-12-17T12:00:00Z');
  const old: PatEntry = {
    id: 'pat-1', name: 'etl', createdAt: '2026-12-10T12:00:00Z', expiresAt: '2026-12-17T12:00:00Z',
    revoked: false,
    scope: {
      roles: ['a,b', ' reader'], databases: [' sales'], pools: ['bi '], tools: ['run_sql', 'rest'],
      verbCeiling: 'RO', dropAdmin: true, stmtTimeoutMs: 5000, maxRows: 100, branchOnly: true,
    },
  };
  const roundTrip = (p: PatEntry, picker: boolean) => patCreateRequest(replaceFormValues(p, now, null), p, picker);

  it('keeps a name holding a comma or edge spaces as it is, on every list axis', () => {
    // Split on ',' and trimmed, `a,b` would name roles `a` and `b`, and ` reader` the role `reader`.
    for (const picker of [true, false]) {
      const req = roundTrip(old, picker);
      expect(req.roles).toEqual(['a,b', ' reader']);
      expect(req.databases).toEqual([' sales']);
      expect(req.pools).toEqual(['bi ']);
    }
    const typedTools = { ...old, scope: { ...old.scope, tools: ['x,y', ' z'] } };
    expect(roundTrip(typedTools, false).tools).toEqual(['x,y', ' z']);
  });

  it('sends every untouched axis as the old token has it', () => {
    for (const picker of [true, false]) {
      const req = roundTrip(old, picker);
      expect(req.tools).toEqual(['run_sql', 'rest']);
      expect(req.verbCeiling).toBe('RO');
      expect(req.dropAdmin).toBe(true);
      expect(req.stmtTimeoutMs).toBe(5000);
      expect(req.maxRows).toBe(100);
      expect(req.branchOnly).toBe(true);
    }
    const open = roundTrip({ ...old, scope: { ...old.scope, roles: null, pools: undefined } }, true);
    expect(open.roles).toBeUndefined();
    expect(open.pools).toBeUndefined();
  });

  it('keeps an axis the old token reached nothing on', () => {
    const none = { ...old, scope: { roles: [], databases: [], pools: [], tools: [] } };
    for (const picker of [true, false]) {
      const req = roundTrip(none, picker);
      expect([req.roles, req.databases, req.pools, req.tools]).toEqual([[], [], [], []]);
    }
  });

  it('parses an edited field as typed', () => {
    const form = { ...replaceFormValues(old, now, null), roles: 'x, y ', pools: '', toolPicks: ['run_sql'], tools: 'p,q' };
    expect(patCreateRequest(form, old, true).roles).toEqual(['x', 'y']);
    expect(patCreateRequest(form, old, true).pools).toBeUndefined();
    expect(patCreateRequest(form, old, true).tools).toEqual(['run_sql']);
    expect(patCreateRequest(form, old, false).tools).toEqual(['p', 'q']);
  });

  it('reads a plain create from the fields alone', () => {
    const form = { ...replaceFormValues({ ...old, scope: null }, now, null), roles: 'a, b', name: ' etl ' };
    const req = patCreateRequest(form, null, true);
    expect(req.name).toBe('etl');
    expect(req.roles).toEqual(['a', 'b']);
    expect([req.databases, req.pools, req.tools]).toEqual([undefined, undefined, undefined]);
  });
});

describe('replaceAxis', () => {
  it('keeps an axis the old token reached nothing on, which a blank field would widen', () => {
    expect(replaceAxis('', [])).toEqual([]);
    expect(replaceAxis('  ', [])).toEqual([]);
    expect(replaceAxis([], [])).toEqual([]);
    expect(replaceAxis('a', [])).toEqual(['a']);
    expect(replaceAxis(['a'], [])).toEqual(['a']);
  });
  it('sends the old array as it is while the field holds what Replace wrote', () => {
    expect(replaceAxis('a,b,  reader', ['a,b', ' reader'])).toEqual(['a,b', ' reader']);
    expect(replaceAxis(['run_sql', 'rest'], ['run_sql', 'rest'])).toEqual(['run_sql', 'rest']);
    expect(replaceAxis('', null)).toBeUndefined();
    expect(replaceAxis([], undefined)).toBeUndefined();
  });
  it('otherwise reads the field as typed', () => {
    expect(replaceAxis('', undefined)).toBeUndefined();
    expect(replaceAxis('', ['a'])).toBeUndefined();
    expect(replaceAxis([], ['a'])).toBeUndefined();
    expect(replaceAxis('b, c', ['a'])).toEqual(['b', 'c']);
    expect(replaceAxis(['rest', 'run_sql'], ['run_sql', 'rest'])).toEqual(['rest', 'run_sql']);
  });
});

describe('liveDescendantCount', () => {
  const now = new Date('2026-12-17T12:00:00Z');
  const tok = (id: string, parentId: string | null, extra: Partial<PatEntry> = {}): PatEntry => ({
    id, name: id, createdAt: '2026-12-10T12:00:00Z', expiresAt: '2027-01-10T12:00:00Z',
    revoked: false, parentId, ...extra,
  });

  it('counts the live tokens made from a token, at any depth', () => {
    const tokens = [
      tok('root', null), tok('c1', 'root'), tok('c2', 'c1'),
      tok('c3', 'root', { revoked: true }), tok('c4', 'root', { expiresAt: '2026-12-12T12:00:00Z' }),
      tok('other', null), tok('x', 'other'),
    ];
    expect(liveDescendantCount('root', tokens, now)).toBe(2);
    expect(liveDescendantCount('c2', tokens, now)).toBe(0);
  });
});

describe('tokenNoticeText', () => {
  it('names what needs attention, or nothing', () => {
    expect(tokenNoticeText(0, 0)).toBeNull();
    expect(tokenNoticeText(1, 0)).toBe('1 of your access tokens expires soon.');
    expect(tokenNoticeText(2, 0)).toBe('2 of your access tokens expire soon.');
    expect(tokenNoticeText(0, 1)).toBe('1 of your access tokens was stopped by a maximum token lifetime.');
    expect(tokenNoticeText(2, 3)).toBe(
      '2 of your access tokens expire soon, and 3 were stopped by a maximum token lifetime.',
    );
  });
});

describe('the banner dismissal', () => {
  it('round-trips under its key, and clears', () => {
    const m = new Map<string, string>();
    const s = {
      getItem: (k: string) => m.get(k) ?? null,
      setItem: (k: string, v: string) => { m.set(k, v); },
      removeItem: (k: string) => { m.delete(k); },
    };
    expect(readTokenNoticeDismissed(s)).toBe(false);
    writeTokenNoticeDismissed(true, s);
    expect(m.get(TOKEN_NOTICE_DISMISSED_KEY)).toBe('1');
    expect(TOKEN_NOTICE_DISMISSED_KEY).toBe('qod.tokenNoticeDismissed');
    expect(readTokenNoticeDismissed(s)).toBe(true);
    writeTokenNoticeDismissed(false, s);
    expect(m.has(TOKEN_NOTICE_DISMISSED_KEY)).toBe(false);
    expect(readTokenNoticeDismissed(s)).toBe(false);
  });
  it('reads as not dismissed when storage throws or is missing, and never throws', () => {
    const throwing = {
      getItem: () => { throw new Error('blocked'); },
      setItem: () => { throw new Error('blocked'); },
      removeItem: () => { throw new Error('blocked'); },
    };
    expect(readTokenNoticeDismissed(throwing)).toBe(false);
    expect(() => writeTokenNoticeDismissed(true, throwing)).not.toThrow();
    expect(() => writeTokenNoticeDismissed(false, throwing)).not.toThrow();
    expect(readTokenNoticeDismissed(undefined)).toBe(false);
  });
});
