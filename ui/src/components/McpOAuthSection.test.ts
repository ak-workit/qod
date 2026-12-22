import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import type { TenantResponse } from '../api/types';
import { McpOAuthSummary } from './McpOAuthSection';

const acme = { id: 'acme', name: 'acme', displayName: 'Acme' } as TenantResponse;
const render = (t: Partial<TenantResponse>, issuer: string | null) =>
  renderToStaticMarkup(createElement(McpOAuthSummary, { tenant: { ...acme, ...t }, issuer }));

describe('McpOAuthSummary', () => {
  it('shows the tenant URL when the feature is on and the tenant allows it', () => {
    const html = render({ mcpOAuth: true }, 'https://qod.example');
    expect(html).toContain('Allowed');
    expect(html).toContain('https://qod.example/mcp/t/acme');
  });
  it('shows no URL for a tenant whose id has no tenant URL', () => {
    const html = render({ id: 'Old_Tenant', mcpOAuth: true }, 'https://qod.example');
    expect(html).toContain('Allowed');
    expect(html).not.toContain('/mcp/t/');
    expect(html).not.toContain('<code>');
    expect(html).toContain('cannot appear in an MCP URL, so its users connect with a personal access token');
  });
  it('says the tenant turned it off', () => {
    expect(render({ mcpOAuth: false }, 'https://qod.example')).toContain('Off for this tenant');
  });
  it('says the manager has it off, whatever the tenant says', () => {
    expect(render({ mcpOAuth: true }, null)).toContain('Off on this manager (QOD_MCP_OAUTH_ENABLED)');
  });
});
