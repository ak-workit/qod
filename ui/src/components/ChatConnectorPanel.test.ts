import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ChatConnectorPanel from './ChatConnectorPanel';

const render = (tenantAllows: boolean | null) => renderToStaticMarkup(createElement(ChatConnectorPanel, {
  issuer: 'https://qod.example', tenant: 'acme', tenantAllows,
}));
const optOut = 'Your tenant turned off OAuth sign-in for chat clients. Use a token below, or ask an admin.';

describe('ChatConnectorPanel', () => {
  it('tells a user whose tenant turned OAuth sign-in off, and names no URL', () => {
    const html = render(false);
    expect(html).toContain('Connect a chat client');
    expect(html).toContain(optOut);
    expect(html).not.toContain('/mcp/t/');
    expect(html).not.toContain('claude mcp add');
  });
  it('shows the tenant URL and the steps while the tenant allows it', () => {
    const html = render(true);
    expect(html).toContain('Add it as a custom connector: no token needed.');
    expect(html).toContain('<code>https://qod.example/mcp/t/acme</code>');
    expect(html).toContain('aria-label="Copy the URL"');
    expect(html).toContain('claude mcp add --transport http qod https://qod.example/mcp/t/acme');
    expect(html).not.toContain(optOut);
  });
  it('shows the URL when whoami named no answer (an older manager)', () => {
    const html = render(null);
    expect(html).toContain('<code>https://qod.example/mcp/t/acme</code>');
    expect(html).not.toContain(optOut);
  });
});
