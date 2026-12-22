const GRANT_ID = /^oag-[0-9a-f]{32}$/;

/** What history shows beside a statement run through an OAuth grant of MCP: the client's host, or
  * a chat client when the grant is gone. Null for any other statement. */
export function viaClient(h: { patId?: string | null; client?: string | null }): string | null {
  if (!h.patId || !GRANT_ID.test(h.patId)) return null;
  return h.client ? `via ${h.client}` : 'via a chat client';
}
