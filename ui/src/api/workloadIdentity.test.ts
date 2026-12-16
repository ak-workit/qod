import { describe, expect, it } from 'vitest';
import {
  EMPTY_ISSUER_FORM,
  audienceNote,
  checkLine,
  issuerCreateRequest,
  issuerFormReady,
  issuerPresets,
  mappableUsers,
  mayCarryProofs,
  parseRegions,
  regionsOf,
  subjectHint,
} from './workloadIdentity';
import type { UserResponse, WorkloadDefaults, WorkloadIssuer } from './types';

const defaults: WorkloadDefaults = {
  enabled: true,
  audience: 'wh.example.com',
  awsRegions: ['us-east-1', 'eu-west-3'],
  presets: [{ name: 'corp-aws', kind: 'aws', config: { regions: ['us-east-1'] }, audience: null }],
  kinds: ['aws'],
};

describe('parseRegions', () => {
  it('splits on commas and spaces, trims, keeps each once', () => {
    expect(parseRegions(' us-east-1, eu-west-3  us-east-1,,')).toEqual(['us-east-1', 'eu-west-3']);
    expect(parseRegions('')).toEqual([]);
  });
});

describe('issuerPresets', () => {
  it('starts with AWS on the deployment regions, then the operator presets', () => {
    expect(issuerPresets(defaults)).toEqual([
      { label: 'AWS', form: { name: 'aws', kind: 'aws', regions: 'us-east-1, eu-west-3', audience: '' } },
      { label: 'corp-aws', form: { name: 'corp-aws', kind: 'aws', regions: 'us-east-1', audience: '' } },
    ]);
  });
  it('reads no regions from a config without them', () => {
    expect(regionsOf({})).toEqual([]);
    expect(regionsOf({ regions: ['a', 3] })).toEqual(['a']);
  });
});

describe('issuerCreateRequest', () => {
  it('trims, parses the regions and leaves out an empty audience', () => {
    expect(issuerCreateRequest('acme', { name: ' corp ', kind: 'aws', regions: 'us-east-1', audience: ' ' })).toEqual({
      tenant: 'acme', name: 'corp', kind: 'aws', config: { regions: ['us-east-1'] },
    });
    expect(issuerCreateRequest('acme', { name: 'c', kind: 'aws', regions: 'a', audience: 'x.example.com' }).audience)
      .toBe('x.example.com');
  });
  it('is ready with a name and a region', () => {
    expect(issuerFormReady(EMPTY_ISSUER_FORM)).toBe(false);
    expect(issuerFormReady({ ...EMPTY_ISSUER_FORM, name: 'c', regions: 'us-east-1' })).toBe(true);
  });
});

describe('notes', () => {
  const issuer: WorkloadIssuer = {
    name: 'corp', kind: 'aws', config: { regions: ['us-east-1'] }, issuerKey: 'aws:aws',
    audience: null, effectiveAudience: null, createdAt: 0, updatedAt: 0,
  };
  it('warns about an issuer no proof can reach', () => {
    expect(audienceNote(issuer)).toContain('QOD_WORKLOAD_AUDIENCE');
    expect(audienceNote({ ...issuer, effectiveAudience: 'wh.example.com' })).toBeNull();
  });
  it('words a check', () => {
    expect(checkLine({ ok: true, user: 'alice', issuer: 'corp', subject: 'arn:x' })).toBe(
      'Signs in as alice through corp (arn:x).',
    );
    expect(checkLine({ ok: false, reason: 'no_mapping', explanation: 'No mapping names this identity.' }))
      .toBe('No mapping names this identity.');
    expect(checkLine({ ok: false, reason: 'no_mapping' })).toBe('Refused: no_mapping');
  });
});

describe('mappableUsers', () => {
  const user = (id: string, tenant: string | null, username: string): UserResponse => ({
    id, tenant, username, kind: 'user', enabled: true, roles: [], groups: [], poolGrants: [],
  });
  it('keeps every tenant row, whose tenant is the display name, and no tenant-less row', () => {
    // `/api/user/list?tenant=acme` of tenant id `acme`, display name `Acme`.
    const rows = [user('1', 'Acme', 'ann'), user('2', 'Acme', 'alice'), user('3', null, 'admin')];
    expect(mappableUsers(rows).map(u => u.username)).toEqual(['ann', 'alice']);
  });
});

describe('subjectHint', () => {
  const aws = (issuerKey: string): WorkloadIssuer => ({
    name: 'corp', kind: 'aws', config: {}, issuerKey, createdAt: 0, updatedAt: 0,
  });
  it("names a role ARN in the issuer's own partition", () => {
    expect(subjectHint(aws('aws:aws'))).toBe('arn:aws:iam::<account>:role/<name>');
    expect(subjectHint(aws('aws:aws-cn'))).toBe('arn:aws-cn:iam::<account>:role/<name>');
    expect(subjectHint(aws('aws:aws-us-gov'))).toBe('arn:aws-us-gov:iam::<account>:role/<name>');
    expect(subjectHint(aws('other'))).toBe('arn:<partition>:iam::<account>:role/<name>');
  });
  it('has none for another kind or no issuer', () => {
    expect(subjectHint({ ...aws('gcp:x'), kind: 'gcp' })).toBeNull();
    expect(subjectHint(undefined)).toBeNull();
  });
});

describe('mayCarryProofs', () => {
  it('allows HTTPS, and plain HTTP to this host only', () => {
    for (const href of [
      'https://manager.example.com/ui/t/acme/workload-identities',
      'http://localhost:20900/ui/',
      'http://127.0.0.1:20900/ui/',
      'http://127.8.9.10/ui/',
      'http://[::1]:20900/ui/',
    ]) {
      expect(mayCarryProofs(href), href).toBe(true);
    }
  });

  it('refuses plain HTTP off this host, other schemes and what does not parse', () => {
    for (const href of [
      'http://manager.example.com:20900/ui/',
      'http://10.0.0.5:20900/ui/',
      'http://0.0.0.0:20900/ui/',
      'http://localhost.example.com/ui/',
      'http://127.0.0.1.example.com/ui/',
      'http://[::ffff:10.0.0.5]/ui/',
      'file:///tmp/index.html',
      'not a url',
    ]) {
      expect(mayCarryProofs(href), href).toBe(false);
    }
  });
});
