import { isRunning } from './exports';
import type { ExportListResponse } from './types';

/** How long after a read the next one goes, while an export runs. */
export const POLL_EVERY_MS = 3000;

export interface ExportPollDeps {
  read: () => Promise<ExportListResponse>;
  onRead: (r: ExportListResponse) => void;
  onError: (e: unknown) => void;
  /** Whether nobody sees the page (another tab, a minimized window). */
  hidden: () => boolean;
  setTimer: (fn: () => void, ms: number) => unknown;
  clearTimer: (handle: unknown) => void;
}

export interface ExportPoll {
  /** Reads the list now, or right after the read that is out, which may be older than what the
    * caller just did. Ends once that read was answered. */
  refresh: () => Promise<void>;
  /** The page shows again: reads at once when a read was due meanwhile. */
  shown: () => void;
  stop: () => void;
}

/** Keeps a list of exports current: while one of them runs, or after a read that failed, it is read
  * again every [[POLL_EVERY_MS]], one read at a time, and none while the page is hidden. */
export function pollExports(deps: ExportPollDeps): ExportPoll {
  let stopped = false;
  let again = false;
  let timer: unknown = null;
  let reading: Promise<void> | null = null;
  let next: Promise<void> | null = null;

  function clear() {
    if (timer !== null) deps.clearTimer(timer);
    timer = null;
  }

  async function read(): Promise<void> {
    try {
      const r = await deps.read();
      if (stopped) return;
      again = r.exports.some(isRunning);
      deps.onRead(r);
    } catch (e) {
      if (stopped) return;
      again = true;
      deps.onError(e);
    }
    if (again) timer = deps.setTimer(due, POLL_EVERY_MS);
  }

  function start(): Promise<void> {
    if (stopped) return Promise.resolve();
    clear();
    reading = read().finally(() => { reading = null; });
    return reading;
  }

  function refresh(): Promise<void> {
    if (reading === null) return start();
    next ??= reading.then(() => { next = null; return start(); });
    return next;
  }

  /** The timer: on a hidden page it is dropped, and [[shown]] reads instead. */
  function due() {
    timer = null;
    if (!deps.hidden()) void refresh();
  }

  return {
    refresh,
    shown: () => { if (!stopped && again && timer === null && reading === null) void refresh(); },
    stop: () => { stopped = true; clear(); },
  };
}
