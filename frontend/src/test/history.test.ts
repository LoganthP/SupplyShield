import { describe, it, expect } from 'vitest';
import { comparable, delta, latest, ordered } from '../features/history';
import { remediation } from '../features/Intelligence';
import { diffInventory } from '../features/Journey';
import { kind, prune, root, pathFor, type Edge } from '../features/dependencies/space';
import type { Scan, VulnerabilityFinding, ComponentNode } from '@/types';

const scan = (id: string) =>
  ({
    id,
    project_id: 'a',
    status: 'completed',
    options: { vulnerability_analysis: true },
    scanner_versions: { 'osv-scanner': 'CLI' },
    risk_breakdown: {},
    completed_at: '2026-01-0' + id + 'T00:00:00Z',
  }) as unknown as Scan;
const finding = (id: string) =>
  ({ primary_id: id, package_name: 'pkg', ecosystem: 'npm', severity: 'CRITICAL' }) as VulnerabilityFinding;
describe('Retained evidence', () => {
  it('keeps the earliest completed baseline and ignores failed repeats', () => {
    const scans = [scan('2'), { ...scan('3'), status: 'failed' }, scan('1')];
    expect(ordered(scans)[0].id).toBe('1');
    expect(latest(scans).map((x) => x.id)).toEqual(['2']);
  });
  it('does not claim remediation after OSV failures', () => {
    const b = { ...scan('2'), scanner_versions: { 'osv-scanner': 'error' } };
    expect(comparable(scan('1'), b)).toBe(false);
    expect(remediation([scan('1'), b], [[finding('a')], []], 7)['Mean time to absence']).toBe('Unavailable');
  });
  it('counts a persistent issue once across versions and times first absence', () => {
    const a = finding('a'),
      b = finding('b');
    const d = delta([a, b], [{ ...a, installed_version: '2', severity: 'LOW' }]);
    expect(d.New).toEqual([]);
    expect(d.Resolved).toHaveLength(1);
    expect(d.Severity).toHaveLength(1);
    expect(remediation([scan('1'), scan('3')], [[a, b], [a]], 1)['Critical mean']).toBe('2.00 d');
  });
  it('keeps parallel package versions in comparisons', () => {
    const a = { packages: [{ name: 'npm/a', version: '1' }], edges: [], licenses: [], sbom: [] };
    const d = diffInventory(a, { ...a, packages: [...a.packages, { name: 'npm/a', version: '2' }] });
    expect(d.Updated).toEqual(['npm/a · 1 → 1, 2']);
    expect(d.Relationships).toBeNull();
  });
  it('handles cycles, orphan nodes and shared paths', () => {
    const links: Edge[] = [
      [root, 'a'],
      ['a', 'b'],
      ['b', 'a'],
      ['a', 'd'],
      [root, 'c'],
      ['c', 'd'],
    ];
    expect(pathFor('b', links)).toEqual([root, 'a', 'b']);
    expect(pathFor('x', links)).toEqual([]);
    expect(prune(links, new Set(['a']))).toEqual(new Set(['b']));
    expect(kind({ is_direct: false } as ComponentNode)).toEqual('Unclassified');
  });
});
