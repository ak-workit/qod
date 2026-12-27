import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import type { ExportJob } from '../api/types';
import { NOTHING_SAID } from '../api/exportList';
import { CallsSaid, ExportsBody, type ExportsBodyProps } from './ExportsSection';

const job = (status: string, more: Partial<ExportJob> = {}): ExportJob => ({
  id: `exp-${status}`, tenant: 'acme', user: 'alice', destination: 'finance', database: 'acme_sales', pool: 'bi',
  sql: 'SELECT 1', sqlTruncated: false, format: 'csv', spreadsheet: false, status, tries: 1,
  location: 's3://b/f/alice/x.csv', rows: null, bytes: null, errorCode: null, error: null,
  createdAt: '2026-12-26T10:00:00Z', finishedAt: null, ...more,
});
const noop = () => {};
const render = (more: Partial<ExportsBodyProps>) => renderToStaticMarkup(createElement(ExportsBody, {
  rows: [], enabled: true, who: 'mine', readError: null, busy: null, open: new Set<string>(), read: {},
  onDownload: noop, onCancel: noop, onRunAgain: noop, onToggle: noop, onRead: noop, ...more,
}));
/** The text a reader sees: no tag, and so no title. */
const seen = (html: string) =>
  html.replace(/<\/?code>/g, '').replace(/<[^>]*>/g, ' ').replace(/&#x27;/g, "'").replace(/\s+/g, ' ');
const buttons = (html: string) =>
  [...html.matchAll(/<button([^>]*)>([^<]*)<\/button>/g)].map(m => `${m[2]}${m[1].includes('disabled') ? ' (off)' : ''}`);

describe('CallsSaid', () => {
  it('shows why an action failed beside why a statement was not read, and the notice', () => {
    const html = renderToStaticMarkup(createElement(CallsSaid, {
      said: { failed: 'you already run an export', unread: 'server unreachable', notice: { of: 'cancel:exp-1', text: 'Cancel asked.' } },
    }));
    expect(seen(html)).toContain('Error: you already run an export');
    expect(seen(html)).toContain('The statement could not be read: server unreachable');
    expect(seen(html)).toContain('Cancel asked.');
    expect(renderToStaticMarkup(createElement(CallsSaid, { said: NOTHING_SAID }))).toBe('');
  });
});

describe('ExportsBody', () => {
  it('shows each export with its size and what its owner may do with it', () => {
    const html = render({ rows: [job('succeeded', { rows: 1200, bytes: 3 * 1024 * 1024 })] });
    expect(seen(html)).toContain('finance (CSV)');
    expect(seen(html)).toContain('Succeeded');
    expect(seen(html)).toContain('3.0 MiB');
    expect(buttons(html)).toEqual(['Details', 'Download', 'Run again']);
    expect(buttons(render({ rows: [job('running')] }))).toEqual(['Details', 'Cancel']);
    expect(buttons(render({ rows: [job('failed', { errorCode: 'timeout', error: 'too long' })] }))).toEqual(['Details', 'Run again']);
  });

  it('gives an admin every user\'s exports, and no action but reading them', () => {
    const html = render({ rows: [job('succeeded'), job('running', { user: 'bob' })], who: 'tenant' });
    expect(seen(html)).toContain('bob');
    expect(buttons(html)).toEqual(['Details', 'Details']);
    expect(seen(render({ rows: [job('succeeded')] }))).not.toContain('alice');
  });

  it('says that exports are off, and then offers none', () => {
    const html = render({ rows: [job('failed'), job('succeeded')], enabled: false });
    expect(seen(html)).toContain('Exports are off on this manager (QOD_EXPORT_ENABLED): none can be started.');
    expect(buttons(html)).toEqual(['Details', 'Details', 'Download']);
    expect(seen(render({}))).not.toContain('Exports are off');
  });

  it('writes the error under the status, without a hover', () => {
    const html = render({ rows: [job('failed', { errorCode: 'timeout', error: 'the export passed its limit' })] });
    expect(seen(html)).toMatch(/Failed timeout: the export passed its limit/);
  });

  it('says where a file may be, and still offers to run the export again', () => {
    for (const errorCode of ['publish_unknown', 'replica_lost']) {
      const html = render({ rows: [job('failed', { errorCode, error: 'it may be at its destination' })] });
      expect(seen(html)).toContain('The file may be at s3://b/f/alice/x.csv: check there before you run it again.');
      expect(buttons(html)).toContain('Run again');
    }
    expect(seen(render({ rows: [job('failed', { errorCode: 'timeout' })] }))).not.toContain('may be at');
    // Of another user's export, the admin reads the same, and has no button to run it.
    expect(seen(render({ who: 'tenant', rows: [job('failed', { errorCode: 'replica_lost' })] })))
      .toContain('The file may be at s3://b/f/alice/x.csv: check there before it is run again.');
  });

  it('shows the code of an export whose statement is cut, and offers to read the rest', () => {
    const cut = job('failed', { sql: 'SELECT the start', sqlTruncated: true, errorCode: 'refused' });
    for (const who of ['mine', 'tenant'] as const) {
      expect(seen(render({ who, rows: [cut] }))).toContain('Failed refused: Details has the reason.');
      const open = render({ who, rows: [cut], open: new Set([cut.id]) });
      expect(seen(open)).toContain('SELECT the start...');
      expect(buttons(open)).toContain('Read the whole statement and the reason');
      const read = render({
        who, rows: [cut], open: new Set([cut.id]),
        read: { [cut.id]: { ...cut, sql: 'SELECT the start and the end', sqlTruncated: false, error: 'not granted' } },
      });
      expect(seen(read)).toContain('SELECT the start and the end');
      expect(seen(read)).toContain('refused: not granted');
      expect(buttons(read)).not.toContain('Read the whole statement and the reason');
    }
    const going = job('running', { sqlTruncated: true });
    expect(buttons(render({ rows: [going], open: new Set([going.id]) }))).toContain('Read the whole statement');
  });

  it('has the statement, the database and the location in the details', () => {
    const row = job('succeeded', { spreadsheet: true, tries: 2 });
    expect(seen(render({ rows: [row] }))).not.toContain('SELECT 1');
    const text = seen(render({ rows: [row], open: new Set([row.id]) }));
    for (const s of ['SELECT 1', 'acme_sales', 'bi', 's3://b/f/alice/x.csv', 'exp-succeeded', 'CSV for a spreadsheet', 'Tries 2']) {
      expect(text).toContain(s);
    }
  });

  it('turns its buttons off while a call runs, and says which one', () => {
    const rows = [job('running'), job('succeeded')];
    expect(buttons(render({ rows, busy: 'cancel:exp-running' })))
      .toEqual(['Details', 'Cancelling... (off)', 'Details', 'Download (off)', 'Run again (off)']);
    expect(buttons(render({ rows, busy: 'again:exp-succeeded' }))).toContain('Starting... (off)');
    expect(buttons(render({ rows, busy: 'download:exp-succeeded' }))).toContain('Downloading... (off)');
  });

  it('keeps the rows under an error, and shows a failed first read as its error alone', () => {
    const kept = render({ rows: [job('running')], readError: 'server unreachable' });
    expect(seen(kept)).toContain('Error: server unreachable');
    expect(buttons(kept)).toContain('Cancel');
    expect(seen(render({ rows: null }))).toContain('Loading...');
    const failed = seen(render({ rows: null, readError: 'server unreachable' }));
    expect(failed).toContain('Error: server unreachable');
    expect(failed).not.toContain('Loading...');
  });

  it('shows other users\' text as text, never as markup or a link', () => {
    const evil = '<img src=x onerror=alert(1)>';
    const row = job('failed', { user: evil, sql: evil, error: evil, errorCode: 'publish_unknown', location: `s3://b/${evil}` });
    const html = render({ who: 'tenant', rows: [row], open: new Set([row.id]) });
    expect(html).not.toContain('<img');
    expect(html).not.toContain('href');
    expect(html).toContain('&lt;img');
  });
});
