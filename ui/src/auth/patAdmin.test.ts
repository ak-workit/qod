import { describe, expect, it } from 'vitest';
import { adminStanding } from './patAdmin';

describe('adminStanding', () => {
  it('reads an unrestricted or absent scope as inherited from the owner', () => {
    expect(adminStanding(null)).toBe('inherited');
    expect(adminStanding(undefined)).toBe('inherited');
    expect(adminStanding({})).toBe('inherited');
  });

  it('reads dropAdmin and every data axis as dropped, an empty list included', () => {
    expect(adminStanding({ dropAdmin: true })).toBe('dropped');
    expect(adminStanding({ roles: ['analyst'] })).toBe('dropped');
    expect(adminStanding({ databases: [] })).toBe('dropped');
    expect(adminStanding({ pools: ['bi'] })).toBe('dropped');
    expect(adminStanding({ branchOnly: true })).toBe('dropped');
    expect(adminStanding({ tools: ['run_sql'], databases: ['db'] })).toBe('dropped');
  });

  it('reads a read-write or DDL ceiling as dropped, a read-only or ALL one as kept', () => {
    expect(adminStanding({ verbCeiling: 'RW' })).toBe('dropped');
    expect(adminStanding({ verbCeiling: 'DDL' })).toBe('dropped');
    expect(adminStanding({ verbCeiling: 'rw' })).toBe('dropped');
    expect(adminStanding({ verbCeiling: 'RO' })).toBe('inherited');
    expect(adminStanding({ verbCeiling: 'ALL' })).toBe('inherited');
    expect(adminStanding({ verbCeiling: 'RW', tools: ['run_sql'] })).toBe('dropped');
  });

  it('reads a tools list alone as dropped on the REST API only', () => {
    expect(adminStanding({ tools: ['run_sql'] })).toBe('dropped-on-api');
    expect(adminStanding({ tools: [] })).toBe('dropped-on-api');
  });

  it('keeps the standing under a verb ceiling, a row cap or a timeout', () => {
    expect(
      adminStanding({ verbCeiling: 'RO', maxRows: 10, stmtTimeoutMs: 1000, dropAdmin: false }),
    ).toBe('inherited');
  });
});
