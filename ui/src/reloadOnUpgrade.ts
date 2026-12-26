/** A console left open over an upgrade of the manager: the pages it has not loaded yet are files the
 *  new build does not have. */

/** Not twice within this time: during a rolling upgrade two builds may answer in turn. */
const RELOAD_EVERY_MS = 60_000;
const RELOADED_AT = 'qod.console.reloadedAt';

export type ReloadDeps = {
  /** The script this console started with; null under the dev server. */
  loaded: string | null;
  fetchPage: () => Promise<string>;
  now: () => number;
  storage: Pick<Storage, 'getItem' | 'setItem'>;
  reload: () => void;
};

/** The script a page of the console starts with; null when `html` is no page of a built console. */
export function entryScript(html: string): string | null {
  return /<script[^>]*\ssrc="(\/ui\/assets\/[^"]+)"/.exec(html)?.[1] ?? null;
}

/** Loads the console again when the manager now serves another build of it, and says whether it did.
 *  Anything else (no answer, the same build, a proxy's own page) leaves the console as it is. */
export async function reloadIfUpgraded(deps: ReloadDeps = browserDeps()): Promise<boolean> {
  if (deps.loaded === null) return false;
  try {
    const served = entryScript(await deps.fetchPage());
    if (served === null || served === deps.loaded) return false;
    const last = Number(deps.storage.getItem(RELOADED_AT) ?? 0);
    if (deps.now() - last < RELOAD_EVERY_MS) return false;
    deps.storage.setItem(RELOADED_AT, String(deps.now()));
  } catch {
    return false;
  }
  deps.reload();
  return true;
}

function browserDeps(): ReloadDeps {
  return {
    loaded: entryScript(document.documentElement.outerHTML),
    fetchPage: async () => {
      const r = await fetch('/ui/', { cache: 'no-store' });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.text();
    },
    now: () => Date.now(),
    storage: { getItem: k => sessionStorage.getItem(k), setItem: (k, v) => sessionStorage.setItem(k, v) },
    reload: () => window.location.reload(),
  };
}
