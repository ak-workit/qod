import { describe, expect, it } from 'vitest';
import { CHATGPT_CONNECTOR_VERIFIED, chatConnectorSteps, connectorUrl, oauthMcpNote } from './chatConnector';

describe('connectorUrl', () => {
  it('is the issuer, then /mcp/t/ and the tenant id', () => {
    expect(connectorUrl('https://qod.example.com', 'acme')).toBe('https://qod.example.com/mcp/t/acme');
    expect(connectorUrl('https://qod.example.com/', 'acme')).toBe('https://qod.example.com/mcp/t/acme');
    expect(connectorUrl('https://qod.example.com', 'old_id-2')).toBe('https://qod.example.com/mcp/t/old_id-2');
  });
  it('is null for a tenant id the manager serves no tenant URL for', () => {
    for (const id of ['Acme', '_acme', '-acme', 'ac me', 'acm%65', 'a'.repeat(129), '']) {
      expect(connectorUrl('https://qod.example.com', id)).toBeNull();
    }
    expect(connectorUrl('https://qod.example.com', 'a'.repeat(128))).toBe(`https://qod.example.com/mcp/t/${'a'.repeat(128)}`);
  });
});

describe('chatConnectorSteps', () => {
  it('gives the steps for Claude and Claude Code, with the URL', () => {
    const url = 'https://qod.example.com/mcp/t/acme';
    const steps = chatConnectorSteps(url);
    expect(steps.map(s => s.client)).toEqual(['Claude', 'Claude Code']);
    expect(steps[0].lines).toEqual([
      'Open Settings, then Connectors.',
      'Choose Add custom connector, paste the URL and add it.',
      'Sign in to QoD when Claude asks, and approve the access.',
    ]);
    expect(steps[1].command).toBe(`claude mcp add --transport http qod ${url}`);
    expect(steps[1].lines).toEqual(['Then run /mcp in Claude Code, choose qod and sign in.']);
  });

  it('names ChatGPT only once its connector was tested live', () => {
    expect(CHATGPT_CONNECTOR_VERIFIED).toBe(false);
    expect(chatConnectorSteps('u').some(s => s.client === 'ChatGPT')).toBe(false);
  });
});

describe('oauthMcpNote', () => {
  const issuer = 'https://qod.example.com';
  it('points the MCP setups that sign in with OAuth at the tenant URL', () => {
    for (const tool of ['claude-code', 'claude-desktop', 'mcp'] as const) {
      // The tenant allows it, or whoami named no answer (an older manager): the note stands.
      for (const allowed of [true, null, undefined]) {
        expect(oauthMcpNote(tool, issuer, 'acme', false, allowed)).toBe(
          'Clients that sign in with OAuth need no token: add https://qod.example.com/mcp/t/acme instead.'
        );
      }
    }
  });
  it('says nothing for other tools, a superuser, or a manager without OAuth', () => {
    expect(oauthMcpNote('cursor', issuer, 'acme', false, true)).toBeNull();
    expect(oauthMcpNote('python', issuer, 'acme', false, true)).toBeNull();
    expect(oauthMcpNote('claude-code', issuer, 'acme', true, true)).toBeNull();
    expect(oauthMcpNote('claude-code', null, 'acme', false, true)).toBeNull();
    expect(oauthMcpNote('claude-code', issuer, '', false, true)).toBeNull();
  });
  it('says nothing for a tenant whose id has no tenant URL', () => {
    for (const tool of ['claude-code', 'claude-desktop', 'mcp'] as const) {
      expect(oauthMcpNote(tool, issuer, 'Acme', false, true)).toBeNull();
    }
  });
  it('says nothing to a user whose tenant turned OAuth sign-in off', () => {
    for (const tool of ['claude-code', 'claude-desktop', 'mcp'] as const) {
      expect(oauthMcpNote(tool, issuer, 'acme', false, false)).toBeNull();
    }
  });
});
