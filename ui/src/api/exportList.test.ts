import { describe, expect, it } from 'vitest';
import { NOTHING_SAID, nextToRead, readLabel, saidAfterFailure, saidAfterList, saidAtStart, type Said } from './exportList';
import type { ExportJob } from './types';

const job = (id: string, status: string, more: Partial<ExportJob> = {}): ExportJob =>
  ({ id, status, sql: 'SELECT the start', sqlTruncated: true, errorCode: null, error: null, ...more }) as ExportJob;

describe('nextToRead', () => {
  const next = (rows: ExportJob[], open: string[], read: Record<string, ExportJob>, asked: Record<string, string>) =>
    nextToRead(rows, new Set(open), read, asked)?.id;
  const running = job('exp-1', 'running');
  const ended = job('exp-1', 'failed', { errorCode: 'timeout' });
  it('is a cut export whose details open', () => {
    expect(next([running], ['exp-1'], {}, {})).toBe('exp-1');
    expect(next([running], [], {}, {})).toBeUndefined();
    expect(next([{ ...running, sqlTruncated: false }], ['exp-1'], {}, {})).toBeUndefined();
  });
  it('is that export again, once, as it ends while its details are open', () => {
    const read = { 'exp-1': { ...running, sql: 'SELECT the start and the end', sqlTruncated: false } };
    expect(next([running], ['exp-1'], read, { 'exp-1': 'running' })).toBeUndefined();
    expect(next([ended], ['exp-1'], read, { 'exp-1': 'running' })).toBe('exp-1');
    // Asked for once it had ended: read or not, it is not asked for again.
    expect(next([ended], ['exp-1'], read, { 'exp-1': 'failed' })).toBeUndefined();
    const whole = { 'exp-1': { ...ended, sqlTruncated: false, error: 'too long' } };
    expect(next([ended], ['exp-1'], whole, { 'exp-1': 'failed' })).toBeUndefined();
  });
  it('goes on to the next open export after one that was asked for', () => {
    const rows = [ended, job('exp-2', 'succeeded')];
    expect(next(rows, ['exp-1', 'exp-2'], {}, { 'exp-1': 'failed' })).toBe('exp-2');
  });
});

describe('readLabel', () => {
  it('names the reason too when there is one to read', () => {
    expect(readLabel(job('exp-1', 'running'))).toBe('Read the whole statement');
    expect(readLabel(job('exp-1', 'failed', { errorCode: 'timeout' }))).toBe('Read the whole statement and the reason');
  });
});

describe('what the page says of its calls', () => {
  const cancelled: Said = { failed: null, unread: null, notice: { of: 'cancel:exp-1', text: 'Cancel asked.' } };
  const refused: Said = { failed: 'you already run an export', unread: null, notice: null };
  it('goes as another action starts', () => {
    expect(saidAtStart(cancelled, 'download:exp-2')).toEqual(NOTHING_SAID);
    expect(saidAtStart({ ...refused, unread: 'no answer' }, 'again:exp-2')).toEqual(NOTHING_SAID);
  });
  it('stays while a statement is read, read or not', () => {
    for (const said of [cancelled, refused]) {
      expect(saidAtStart(said, 'read:exp-2')).toEqual(said);
      expect(saidAfterFailure(said, 'read:exp-2', 'no answer')).toEqual({ ...said, unread: 'no answer' });
    }
  });
  it('tells why a statement was not read until it is read again', () => {
    expect(saidAtStart({ ...refused, unread: 'no answer' }, 'read:exp-2')).toEqual(refused);
  });
  it('tells why an action failed', () => {
    expect(saidAfterFailure(NOTHING_SAID, 'cancel:exp-1', 'it has already ended')).toEqual({ ...NOTHING_SAID, failed: 'it has already ended' });
  });
  it('drops the notice of a cancel once that export no longer runs', () => {
    expect(saidAfterList(cancelled, [job('exp-1', 'running'), job('exp-2', 'failed')])).toBe(cancelled);
    expect(saidAfterList(cancelled, [job('exp-1', 'cancelled'), job('exp-2', 'running')])).toEqual(NOTHING_SAID);
    expect(saidAfterList(cancelled, [])).toEqual(NOTHING_SAID);
    expect(saidAfterList({ ...cancelled, failed: 'x' }, []).failed).toBe('x');
  });
  it('keeps any other notice as the list is read', () => {
    const started: Said = { ...NOTHING_SAID, notice: { of: 'again:exp-1', text: 'Export started.' } };
    expect(saidAfterList(started, [job('exp-1', 'failed')])).toBe(started);
    expect(saidAfterList(NOTHING_SAID, [])).toBe(NOTHING_SAID);
  });
});
