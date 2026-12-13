/** The console's idle timeout. The session cookie the manager sets ends `QOD_SESSION_BROWSER_IDLE_SEC`
 *  after its last renewal (never past the session's absolute lifetime); this renews it while the
 *  user is active, and signs the console out once the server says the session ended. Activity is
 *  the user's own input, never a request a page makes by itself, so a page that polls does not keep
 *  an unattended session alive. */

/** The input events that count as the user being there. */
export const ACTIVITY_EVENTS = ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart', 'scroll'] as const;

/** At most one renewal a minute, or a quarter of the idle period when that is shorter (an idle
 *  timeout configured under a few minutes), never more often than every 5 s. */
export const RENEW_EVERY_MS = 60_000;
export const MIN_RENEW_MS = 5_000;

/** How long to wait before asking again when a check could not reach the server. */
export const RETRY_CHECK_MS = 30_000;

export interface IdleSessionDeps {
  now: () => number;
  /** Renews the cookie; resolves the seconds the renewed session has left. */
  refresh: () => Promise<number>;
  /** Reads the live session's seconds left; null when the server names none. */
  secondsLeft: () => Promise<number | null>;
  /** Whether an error from `refresh` / `secondsLeft` means the session is gone (a 401). */
  isGone: (e: unknown) => boolean;
  /** Called once, when the server says the session ended. */
  onExpired: () => void;
  setTimer: (fn: () => void, ms: number) => unknown;
  clearTimer: (handle: unknown) => void;
}

export interface IdleSession {
  /** The user did something. */
  activity: () => void;
  /** The console became visible again: the deadline may have passed while it was hidden. */
  resumed: () => void;
  stop: () => void;
}

/** Watch a session that has `expiresInSec` left now. */
export function startIdleSession(expiresInSec: number, deps: IdleSessionDeps): IdleSession {
  let deadline = deps.now() + expiresInSec * 1000;
  // The first input renews at once: the page may have opened late in the idle period.
  let lastRenew = Number.NEGATIVE_INFINITY;
  let renewEvery = RENEW_EVERY_MS;
  let busy = false;
  let stopped = false;
  let timer: unknown = null;

  function schedule(ms: number) {
    if (timer !== null) deps.clearTimer(timer);
    timer = deps.setTimer(() => { timer = null; void check(); }, Math.max(0, ms));
  }

  function stop() {
    stopped = true;
    if (timer !== null) deps.clearTimer(timer);
    timer = null;
  }

  function expire() {
    if (stopped) return;
    stop();
    deps.onExpired();
  }

  function settle(secondsLeft: number) {
    deadline = deps.now() + secondsLeft * 1000;
    // A second past the deadline, so the check finds it passed on the server too.
    schedule(deadline - deps.now() + 1000);
  }

  /** The local deadline passed: ask the server, since another tab may have renewed the cookie. */
  async function check() {
    if (stopped || busy) return;
    busy = true;
    try {
      const left = await deps.secondsLeft();
      if (stopped) return;
      if (left === null || left <= 0) expire();
      else settle(left);
    } catch (e) {
      if (deps.isGone(e)) expire();
      else if (!stopped) schedule(RETRY_CHECK_MS);
    } finally {
      busy = false;
    }
  }

  async function renew() {
    busy = true;
    lastRenew = deps.now();
    try {
      const left = await deps.refresh();
      if (stopped) return;
      // A renewal answers the whole idle period (less near the session's absolute end).
      renewEvery = Math.min(RENEW_EVERY_MS, Math.max(MIN_RENEW_MS, (left * 1000) / 4));
      settle(left);
    } catch (e) {
      // Anything but a refusal (a network blip) leaves the deadline as it is; the next input after
      // RENEW_EVERY_MS tries again, and the timer still checks at the deadline.
      if (deps.isGone(e)) expire();
    } finally {
      busy = false;
    }
  }

  function activity() {
    if (stopped || busy) return;
    const now = deps.now();
    if (now >= deadline) { void check(); return; }
    if (now - lastRenew >= renewEvery) void renew();
  }

  function resumed() {
    if (stopped || busy) return;
    if (deps.now() >= deadline) void check();
  }

  settle(expiresInSec);
  return { activity, resumed, stop };
}

/** Activity seen outside the console's own window (a module page framed in the console), reported
 *  to whatever session watcher is running. */
const listeners = new Set<() => void>();

export function reportActivity(): void {
  listeners.forEach(f => f());
}

export function onReportedActivity(f: () => void): () => void {
  listeners.add(f);
  return () => { listeners.delete(f); };
}
