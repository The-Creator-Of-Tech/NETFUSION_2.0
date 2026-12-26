import React from 'react';
import { Document, Page, Text, renderToBuffer } from '@react-pdf/renderer';
import { describe, expect, it } from 'vitest';
import { createRequire } from 'node:module';
import { readFileSync, lstatSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { renderReport } from 'netfusion-report-runtime';
import type { ReportData } from './reportTemplate';

const base = resolve(process.cwd());
const lock = JSON.parse(readFileSync(resolve(base, 'package-lock.json'), 'utf8')).packages;

describe('NetFusion local HSL adapter / actual reports', () => {
  it('installs only the source-bound regular local adapter for every locked stylesheet', async () => {
    const adapter = lock['node_modules/hsl-to-hex'];
    expect(adapter.name).toBe('netfusion-local-hsl');
    expect(adapter.resolved).toBe('file:vendor/netfusion-local-hsl.tgz');
    expect(Object.entries(lock).filter(([path, meta]) =>
      path.includes('hsl-to-rgb-for-reals') ||
      (meta as { resolved?: string }).resolved?.includes('registry.npmjs.org/hsl-to-hex/'))).toHaveLength(0);
    const stylesheetPaths = Object.keys(lock).filter(path => path.endsWith('/@react-pdf/stylesheet'));
    expect(stylesheetPaths.length).toBeGreaterThanOrEqual(2);
    const installed = resolve(base, 'node_modules/hsl-to-hex');
    expect(lstatSync(installed).isSymbolicLink()).toBe(false);
    expect(existsSync(resolve(base, 'node_modules/hsl-to-rgb-for-reals'))).toBe(false);
    for (const path of stylesheetPaths) {
      const stylesheetRequire = createRequire(resolve(base, path, 'package.json'));
      expect(stylesheetRequire.resolve('hsl-to-hex')).toBe(resolve(installed, 'index.js'));
      expect(stylesheetRequire('hsl-to-hex/package.json').name).toBe('netfusion-local-hsl');
      const hsl = stylesheetRequire('hsl-to-hex');
      for (const [h, s, l, rgb] of [
        [0, 100, 50, '#ff0000'], [120, 100, 50, '#00ff00'], [240, 100, 50, '#0000ff'],
        [30, 100, 50, '#ff8000'], [360, 100, 50, '#ff0000'], [-120, 100, 50, '#0000ff'],
        [0, 0, 50, '#808080'], [0, 100, 100, '#ffffff'], [0, 100, 0, '#000000'],
      ] as const) expect(hsl(h, s, l)).toBe(rgb);
      // Real published stylesheet transform, not a mock.
      const stylesheet = await import(pathToFileURL(resolve(base, path, 'lib/index.js')).href);
      expect(stylesheet.default({ width: 600, height: 800 }, {
        color: 'hsl(0, 100%, 50%)',
        backgroundColor: 'hsl(120, 100%, 50%)',
      })).toMatchObject({ color: '#FF0000', backgroundColor: '#00FF00' });
    }
  });

  it('renders the real NetFusion report document and a real HSL-styled PDF', async () => {
    const data: ReportData = {
      title: 'Synthetic notice regression report', projectName: 'Authorized fixture',
      generatedAt: '2026-01-01T00:00:00.000Z', generatedBy: 'Fixture analyst',
      sections: ['executiveSummary', 'assetInventory', 'findingsBySeverity', 'recommendations', 'timeline'],
      assets: [{ ip: '192.0.2.1', hostname: 'fixture.example', type: 'HOST', tags: ['synthetic'], findingCount: 1 }],
      findings: [{ type: 'Synthetic finding', severity: 'INFO', description: 'Test evidence only', assetLabel: '192.0.2.1' }],
      timeline: [{ action: 'Fixture imported', createdAt: '2026-01-01T00:00:00.000Z', userName: 'Fixture analyst' }],
      noteText: 'Synthetic data, no live evidence.',
      ai: { executiveSummary: 'Synthetic evidence report.', keyFindings: [], assetSummary: 'One fixture', recommendations: [], riskLevel: 'UNASSESSED' },
    };
    // The production route crosses exactly this external React runtime boundary.
    const report = await renderReport(data);
    const colored = await renderToBuffer(
      <Document><Page><Text style={{ color: 'hsl(0, 100%, 50%)' }}>HSL fixture</Text></Page></Document>
    );
    for (const buffer of [report, colored]) {
      expect(buffer.subarray(0, 4).toString('ascii')).toBe('%PDF');
      expect(buffer.byteLength).toBeGreaterThan(1000);
      expect(buffer.toString('latin1')).toContain('%%EOF');
    }
  }, 20000);
});
