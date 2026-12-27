import { describe, expect, it } from 'vitest';
import { POLL_EVERY_MS, pollExports } from './exportPolling';
import type { ExportJob, ExportListResponse } from './types';

const listed = (...statuses: string[]): ExportListResponse => ({
  enabled: true, exports: statuses.map((status, n) => ({ id: `exp-${n}`, status }) as ExportJob),
});

/** A poll over reads the test answers one by one, a timer it fires and a page it hides. */
function setup() {
  const reads: { ok: (r: ExportListResponse) => void; fail: (e: unknown) => void }[] = [];
  const seen: string[] = [];
  const timers = new Map<number, () => void>();
  let nextTimer = 1;
  const page = { hidden: false };
  const poll = pollExports({
    read: () => new Promise((ok, fail) => { reads.push({ ok, fail }); }),
    onRead: r => { seen.push(r.exports.map(e => e.status).join() || 'none'); },
    onError: e => { seen.push(`error ${String(e)}`); },
    hidden: () => page.hidden,
    setTimer: (fn, ms) => { expect(ms).toBe(POLL_EVERY_MS); timers.set(nextTimer, fn); return nextTimer++; },
    clearTimer: h => { timers.delete(h as number); },
  });
  return {
    poll, reads, seen, timers, page,
    settle: () => new Promise<void>(r => { setTimeout(r, 0); }),
    fire: () => { const [[id, fn]] = [...timers]; timers.delete(id); fn(); },
  };
}

describe('pollExports', () => {
  it('reads again every 3 s while an export runs, and stops at its end', async () => {
    const t = setup();
    expect(POLL_EVERY_MS).toBe(3000);
    void t.poll.refresh();
    t.reads[0].ok(listed('running', 'succeeded'));
    await t.settle();
    expect(t.timers.size).toBe(1);
    t.fire();
    expect(t.reads).toHaveLength(2);
    t.reads[1].ok(listed('succeeded', 'succeeded'));
    await t.settle();
    expect(t.timers.size).toBe(0);
    expect(t.seen).toEqual(['running,succeeded', 'succeeded,succeeded']);
  });

  it('never has two reads out: one asked for meanwhile runs after it, once', async () => {
    const t = setup();
    void t.poll.refresh();
    const afterCancel = t.poll.refresh();
    void t.poll.refresh();
    expect(t.reads).toHaveLength(1);
    t.reads[0].ok(listed('running'));
    await t.settle();
    expect(t.reads).toHaveLength(2);
    expect(t.timers.size).toBe(0);
    t.reads[1].ok(listed('cancelled'));
    await afterCancel;
    expect(t.seen).toEqual(['running', 'cancelled']);
    expect(t.reads).toHaveLength(2);
  });

  it('reads nothing while the page is hidden, and at once when it shows again', async () => {
    const t = setup();
    void t.poll.refresh();
    t.reads[0].ok(listed('running'));
    await t.settle();
    t.page.hidden = true;
    t.fire();
    expect(t.reads).toHaveLength(1);
    expect(t.timers.size).toBe(0);
    t.page.hidden = false;
    t.poll.shown();
    expect(t.reads).toHaveLength(2);
    // Shown while a read is out, or with its timer still set: that one is enough.
    t.poll.shown();
    t.reads[1].ok(listed('running'));
    await t.settle();
    t.poll.shown();
    expect(t.reads).toHaveLength(2);
    expect(t.timers.size).toBe(1);
  });

  it('asks nothing when the page shows again and no export runs', async () => {
    const t = setup();
    void t.poll.refresh();
    t.reads[0].ok(listed('succeeded'));
    await t.settle();
    t.poll.shown();
    expect(t.reads).toHaveLength(1);
  });

  it('tries again after a read that failed', async () => {
    const t = setup();
    void t.poll.refresh();
    t.reads[0].fail('down');
    await t.settle();
    expect(t.seen).toEqual(['error down']);
    t.fire();
    t.reads[1].ok(listed());
    await t.settle();
    expect(t.seen).toEqual(['error down', 'none']);
    expect(t.timers.size).toBe(0);
  });

  it('ends with its page: no timer left, no late answer shown, no read after', async () => {
    const t = setup();
    void t.poll.refresh();
    t.reads[0].ok(listed('running'));
    await t.settle();
    t.poll.stop();
    expect(t.timers.size).toBe(0);
    await t.poll.refresh();
    t.poll.shown();
    expect(t.reads).toHaveLength(1);

    const late = setup();
    void late.poll.refresh();
    void late.poll.refresh();
    late.poll.stop();
    late.reads[0].ok(listed('running'));
    await late.settle();
    expect(late.seen).toEqual([]);
    expect(late.timers.size).toBe(0);
    expect(late.reads).toHaveLength(1);
  });
});
