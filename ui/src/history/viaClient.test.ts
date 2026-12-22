import { describe, expect, it } from 'vitest';
import { viaClient } from './viaClient';

describe('viaClient', () => {
  it('names the client of a statement run through a grant', () => {
    expect(viaClient({ patId: 'oag-' + 'a'.repeat(32), client: 'claude.ai' })).toBe('via claude.ai');
  });
  it('reads a chat client when the grant is gone', () => {
    expect(viaClient({ patId: 'oag-' + 'a'.repeat(32), client: null })).toBe('via a chat client');
  });
  it('says nothing for a PAT or a session', () => {
    expect(viaClient({ patId: 'pat-1', client: null })).toBeNull();
    expect(viaClient({ patId: undefined })).toBeNull();
  });
});
