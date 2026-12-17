import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { EMPTY_ISSUER_FORM } from '../api/workloadIdentity';
import { IssuerKindFields } from './WorkloadIdentitiesSection';

const render = (kind: string) =>
  renderToStaticMarkup(createElement(IssuerKindFields, { form: { ...EMPTY_ISSUER_FORM, kind }, onChange: () => {} }));

describe('IssuerKindFields', () => {
  it('asks an aws issuer for its regions, and nothing else', () => {
    const html = render('aws');
    expect(html).toContain('Regions');
    expect(html).not.toContain('Entra tenant id');
    expect(html).not.toContain('Google Cloud issuer');
  });

  it('asks an azure issuer for its Entra tenant, and for no regions', () => {
    const html = render('azure');
    expect(html).toContain('Entra tenant id');
    expect(html).not.toContain('Regions');
    expect(html).not.toContain('Google Cloud issuer');
  });

  it('asks a gcp issuer for nothing, and says what it accepts and how to map', () => {
    const html = render('gcp');
    expect(html).not.toContain('<input');
    expect(html).toContain("ID tokens Google signs for the issuer&#x27;s audience");
    expect(html).toContain('by its unique id');
  });

  it('shows no field for a kind it does not know (the server refuses such kinds)', () => {
    expect(render('oidc')).toBe('');
  });
});
