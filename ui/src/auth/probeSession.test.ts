import { describe, expect, it } from 'vitest';
import { ApiError } from '../api/client';
import { PROBE_RETRIES, PROBE_WAIT_MS, probeSession } from './probeSession';

/** A server that answers each of `answers` in turn, the last one from then on. */
function server(...answers: (string | ApiError)[]) {
  const seen = { asked: 0, waited: 0 };
  const ask = () => {
    const a = answers[Math.min(seen.asked++, answers.length - 1)];
    return typeof a === 'string' ? Promise.resolve(a) : Promise.reject(a);
  };
  const wait = (ms: number) => { seen.waited += ms; return Promise.resolve(); };
  return { seen, probe: () => probeSession(ask, wait) };
}
const down = new ApiError(503, 'retry', 'auth_unavailable');

describe('probeSession', () => {
  it('asks again while the server cannot read the account', async () => {
    const s = server(down, down, 'alice');
    expect(await s.probe()).toBe('alice');
    expect(s.seen).toEqual({ asked: 3, waited: 2 * PROBE_WAIT_MS });
  });

  it('takes a 401 at once: there is no session', async () => {
    const s = server(new ApiError(401, 'revoked', 'revoked'), 'alice');
    await expect(s.probe()).rejects.toMatchObject({ status: 401 });
    expect(s.seen).toEqual({ asked: 1, waited: 0 });
  });

  it('gives up after a few tries', async () => {
    const s = server(down);
    await expect(s.probe()).rejects.toBe(down);
    expect(s.seen.asked).toBe(PROBE_RETRIES + 1);
  });
});
