import { describe, expect, it } from 'vitest';
import type { PatEntry } from '../api/types';
import {
  latestExpiryLocal, limitDuration, limitReason, limitWords, patActions, patStatus, stoppedByMaximum, stopsConfirmText,
  toLocalInput, userTtlUpdate,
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
