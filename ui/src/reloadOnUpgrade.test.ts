import { describe, expect, it } from 'vitest';
import { entryScript, reloadIfUpgraded, type ReloadDeps } from './reloadOnUpgrade';

const page = (name: string) =>
  `<!doctype html><html><head><script type="module" crossorigin src="/ui/assets/${name}"></script>
   <link rel="modulepreload" href="/ui/assets/shared-aaaaaaaa.js"></head><body></body></html>`;

function deps(over: Partial<ReloadDeps> = {}) {
  const seen = { reloads: 0, asked: 0 };
  const kept = new Map<string, string>();
  const d: ReloadDeps = {
    loaded: '/ui/assets/index-old00000.js',
    fetchPage: async () => { seen.asked++; return page('index-new00000.js'); },
    now: () => 1_000_000,
    storage: { getItem: k => kept.get(k) ?? null, setItem: (k, v) => { kept.set(k, v); } },
    reload: () => { seen.reloads++; },
    ...over,
  };
  return { d, seen };
}

describe('entryScript', () => {
  it('reads the script a page starts with', () => {
    expect(entryScript(page('index-abcd1234.js'))).toBe('/ui/assets/index-abcd1234.js');
  });
  it('is null for anything else, as a proxy may answer in the manager\'s place', () => {
    expect(entryScript('<html><body>502 Bad Gateway</body></html>')).toBeNull();
    expect(entryScript('')).toBeNull();
  });
});

describe('reloadIfUpgraded', () => {
  it('reloads a console the manager serves another build of', async () => {
    const { d, seen } = deps();
    expect(await reloadIfUpgraded(d)).toBe(true);
    expect(seen.reloads).toBe(1);
  });
  it('leaves the page when the build is the same: the failure is something else', async () => {
    const { d, seen } = deps({ loaded: '/ui/assets/index-new00000.js' });
    expect(await reloadIfUpgraded(d)).toBe(false);
    expect(seen.reloads).toBe(0);
  });
  it('leaves the page when the manager does not answer: a reload would lose the console', async () => {
    const { d, seen } = deps({ fetchPage: async () => { throw new TypeError('Failed to fetch'); } });
    expect(await reloadIfUpgraded(d)).toBe(false);
    expect(seen.reloads).toBe(0);
  });
  it('leaves the page when something else answers', async () => {
    const { d, seen } = deps({ fetchPage: async () => '<html>maintenance</html>' });
    expect(await reloadIfUpgraded(d)).toBe(false);
    expect(seen.reloads).toBe(0);
  });
  it('leaves the page under the dev server, which has no built script', async () => {
    const { d, seen } = deps({ loaded: null });
    expect(await reloadIfUpgraded(d)).toBe(false);
    expect(seen.reloads).toBe(0);
  });
  it('reloads once a minute at most: during a rolling upgrade two builds answer in turn', async () => {
    let now = 1_000_000;
    const { d, seen } = deps({ now: () => now });
    await reloadIfUpgraded(d);
    now += 59_000;
    expect(await reloadIfUpgraded(d)).toBe(false);
    expect(seen.reloads).toBe(1);
    now += 2_000;
    expect(await reloadIfUpgraded(d)).toBe(true);
    expect(seen.reloads).toBe(2);
  });
  it('leaves the page where the browser keeps nothing: nothing would stop the next reload', async () => {
    const refuse = () => { throw new Error('denied'); };
    const { d, seen } = deps({ storage: { getItem: refuse, setItem: refuse } });
    expect(await reloadIfUpgraded(d)).toBe(false);
    expect(seen.reloads).toBe(0);
  });
});
