import { isRunning, wholeExport } from './exports';
import type { ExportJob } from './types';

/** The next export to read whole: one whose details are open, whose statement the listing cut, and
  * that was not asked for yet at its present status (`asked`, by id). So it is read as its details
  * open and once more as it ends, whose reason it then has, and never again by itself. */
export function nextToRead(
  rows: ExportJob[], open: ReadonlySet<string>, read: Record<string, ExportJob>, asked: Record<string, string>,
): ExportJob | undefined {
  return rows.find(j => open.has(j.id) && asked[j.id] !== j.status && wholeExport(j, read[j.id]) === null);
}

/** What the button of a cut export reads: its error's text too, which a listing leaves out. */
export function readLabel(j: ExportJob): string {
  return j.errorCode ? 'Read the whole statement and the reason' : 'Read the whole statement';
}

/** What the page says of the calls it made, each named as `cancel:<id>`. */
export interface Said {
  /** Why the last action failed. */
  failed: string | null;
  /** Why the last read of a whole statement failed. */
  unread: string | null;
  /** What the last action did. */
  notice: { of: string; text: string } | null;
}

export const NOTHING_SAID: Said = { failed: null, unread: null, notice: null };

/** Reading a statement is no action: its reader may still need what the last one said. */
const isRead = (call: string) => call.startsWith('read:');

/** As `call` starts: it takes away what the one before it said. */
export function saidAtStart(said: Said, call: string): Said {
  return isRead(call) ? { ...said, unread: null } : NOTHING_SAID;
}

export function saidAfterFailure(said: Said, call: string, why: string): Said {
  return isRead(call) ? { ...said, unread: why } : { ...said, failed: why };
}

/** Once the list was read: what a cancel said goes when that export no longer runs. */
export function saidAfterList(said: Said, rows: ExportJob[]): Said {
  const { notice } = said;
  if (!notice?.of.startsWith('cancel:')) return said;
  return rows.some(j => isRunning(j) && notice.of === `cancel:${j.id}`) ? said : { ...said, notice: null };
}
