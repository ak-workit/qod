import { ApiError } from '../api/client';

export const PROBE_RETRIES = 5;
export const PROBE_WAIT_MS = 2_000;

/** The page's first whoami. A 503 says the server could not read the account just now, nothing about
 *  the session, so it is asked again a few times before the console falls back to signing in. */
export async function probeSession<T>(
  ask: () => Promise<T>,
  wait: (ms: number) => Promise<void> = ms => new Promise(done => { setTimeout(done, ms); }),
): Promise<T> {
  for (let left = PROBE_RETRIES; ; left--) {
    try {
      return await ask();
    } catch (e) {
      if (left === 0 || !(e instanceof ApiError) || e.status !== 503) throw e;
      await wait(PROBE_WAIT_MS);
    }
  }
}
