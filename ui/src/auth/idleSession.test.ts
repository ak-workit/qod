import { describe, expect, it } from 'vitest';
import { RENEW_EVERY_MS, RETRY_CHECK_MS, startIdleSession, type IdleSessionDeps } from './idleSession';

/** A hand-driven clock and timer queue, and a server whose answers the test sets. */
function harness(opts: { refresh?: () => Promise<number>; secondsLeft?: () => Promise<number | null> } = {}) {
  let now = 0;
  let timers: { at: number; fn: () => void; id: number }[] = [];
  let nextId = 1;
  const calls = { refresh: 0, secondsLeft: 0, expired: 0 };
  const gone = new Error('gone');
  const deps: IdleSessionDeps = {
    now: () => now,
    refresh: () => { calls.refresh++; return opts.refresh ? opts.refresh() : Promise.resolve(1800); },
    secondsLeft: () => { calls.secondsLeft++; return opts.secondsLeft ? opts.secondsLeft() : Promise.reject(gone); },
    isGone: e => e === gone,
    onExpired: () => { calls.expired++; },
    setTimer: (fn, ms) => { const id = nextId++; timers.push({ at: now + ms, fn, id }); return id; },
    clearTimer: h => { timers = timers.filter(t => t.id !== h); },
  };
  /** Move the clock, firing every timer due on the way, then let the promises they started settle. */
  async function advance(ms: number) {
    const end = now + ms;
    for (;;) {
      const due = timers.filter(t => t.at <= end).sort((a, b) => a.at - b.at)[0];
      if (!due) break;
      timers = timers.filter(t => t !== due);
      now = due.at;
      due.fn();
      await flush();
    }
    now = end;
  }
  return { deps, calls, gone, advance, setNow: (t: number) => { now = t; } };
}

const flush = () => new Promise(r => setTimeout(r, 0));
const MIN = 60_000;

describe('startIdleSession', () => {
  it('renews on the first input, then at most once a minute', async () => {
    const h = harness();
    const s = startIdleSession(1800, h.deps);
    s.activity();
    await flush();
    expect(h.calls.refresh).toBe(1);
    await h.advance(RENEW_EVERY_MS - 1);
    s.activity();
    await flush();
    expect(h.calls.refresh).toBe(1);
    await h.advance(1);
    s.activity();
    await flush();
    expect(h.calls.refresh).toBe(2);
    s.stop();
  });

  it('renews often enough to keep a short idle period alive', async () => {
    const h = harness({ refresh: () => Promise.resolve(20) });
    const s = startIdleSession(20, h.deps);
    s.activity();
    await flush();
    expect(h.calls.refresh).toBe(1);
    // A quarter of 20 s is 5 s: input every 3 s renews every other time, and the session lives on.
    for (let i = 0; i < 10; i++) {
      await h.advance(3000);
      s.activity();
      await flush();
    }
    expect(h.calls.refresh).toBe(6);
    expect(h.calls.expired).toBe(0);
    s.stop();
  });

  it('signs out at the deadline when the server says the session ended', async () => {
    const h = harness();
    startIdleSession(1800, h.deps);
    await h.advance(30 * MIN);
    expect(h.calls.expired).toBe(0);
    await h.advance(1000);
    expect(h.calls.secondsLeft).toBe(1);
    expect(h.calls.expired).toBe(1);
  });

  it('keeps going when another tab renewed the session', async () => {
    let left: number | null = 600;
    const h = harness({ secondsLeft: () => Promise.resolve(left) });
    startIdleSession(60, h.deps);
    await h.advance(61_000);
    expect(h.calls.expired).toBe(0);
    left = 0;
    await h.advance(601_000);
    expect(h.calls.expired).toBe(1);
  });

  it('pushes the deadline out with each renewal', async () => {
    const h = harness();
    const s = startIdleSession(1800, h.deps);
    await h.advance(20 * MIN);
    s.activity();
    await flush();
    await h.advance(20 * MIN);
    expect(h.calls.secondsLeft).toBe(0);
    await h.advance(11 * MIN);
    expect(h.calls.expired).toBe(1);
  });

  it('checks at once when the console comes back after the deadline', async () => {
    const h = harness();
    const s = startIdleSession(1800, h.deps);
    // Timers in a hidden tab can be held back: the clock moves, the timer has not fired.
    h.setNow(45 * MIN);
    s.resumed();
    await flush();
    expect(h.calls.expired).toBe(1);
  });

  it('treats input after the deadline as a check, not a renewal', async () => {
    const h = harness();
    const s = startIdleSession(1800, h.deps);
    h.setNow(45 * MIN);
    s.activity();
    await flush();
    expect(h.calls.refresh).toBe(0);
    expect(h.calls.expired).toBe(1);
  });

  it('signs out when a renewal is refused', async () => {
    const h = harness({ refresh: () => Promise.reject(h.gone) });
    const s = startIdleSession(1800, h.deps);
    s.activity();
    await flush();
    expect(h.calls.expired).toBe(1);
  });

  it('retries a check the network failed instead of signing out', async () => {
    let fail = true;
    const h = harness({ secondsLeft: () => (fail ? Promise.reject(new Error('offline')) : Promise.resolve(null)) });
    startIdleSession(60, h.deps);
    await h.advance(61_000);
    expect(h.calls.expired).toBe(0);
    fail = false;
    await h.advance(RETRY_CHECK_MS);
    expect(h.calls.expired).toBe(1);
  });

  it('does nothing once stopped', async () => {
    const h = harness();
    const s = startIdleSession(60, h.deps);
    s.stop();
    s.activity();
    await h.advance(10 * MIN);
    expect(h.calls).toEqual({ refresh: 0, secondsLeft: 0, expired: 0 });
  });
});
