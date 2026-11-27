import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { parseNmapXml } from '@/lib/parser/nmap-parser';
import { normalizeNmapScan } from '@/lib/parser/normalizer';
import { analyzeAttackPaths } from '@/lib/analysis/attack-path-analyzer';
import { addAnnotation, getAnnotationsForTarget } from '@/lib/storage/annotation-storage';
import {
  validateFindingInput,
  MAX_SHORT_TEXT_LENGTH,
} from '@/lib/findings/finding-validation';
import {
  buildEvidenceRefsFromSelection,
  resolveEvidenceReferences,
} from '@/lib/findings/evidence-resolver';
import {
  createFinding,
  getFindingsForScan,
  updateFinding,
  deleteFinding,
} from '@/lib/storage/finding-storage';
import { SYNTHETIC_LAB_SCAN_XML } from '@/lib/fixtures/sample-scans';
import { FindingInput } from '@/types/finding';

function createMemoryStorage(): Storage {
  const store = new Map<string, string>();
  return {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.get(key) ?? null;
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    removeItem(key: string) {
      store.delete(key);
    },
    setItem(key: string, value: string) {
      store.set(key, value);
    },
  };
}

function makeValidInput(overrides: Partial<FindingInput> = {}): FindingInput {
  return {
    title: 'Exposed Remote Administration Interface',
    description: 'OpenSSH 8.9p1 observed on TCP port 22.',
    severity: 'Medium',
    severityJustification: 'Verified exposed administrative listener; requires auth policy check.',
    confidence: 'High',
    status: 'Open',
    basis: 'combined',
    affectedHostIps: ['10.10.110.25'],
    affectedServiceIds: ['10.10.110.25:tcp:22'],
    relatedAttackPathIds: ['path-10.10.110.25-remote-administration'],
    evidenceRefs: [],
    technicalImpact: 'Remote administrative access surface exposed to scanned subnet.',
    remediation: {
      recommendedAction: 'Restrict SSH access to administrative jump hosts and enforce key-only auth.',
      verificationSteps: 'Verify port 22 is filtered from unauthorized subnets.',
    },
    ...overrides,
  };
}

describe('Phase 4: Findings Management, Persistence & Evidence Traceability', () => {
  const originalWindow = globalThis.window;

  beforeEach(() => {
    const memStorage = createMemoryStorage();
    Object.defineProperty(globalThis, 'window', {
      value: { localStorage: memStorage },
      configurable: true,
      writable: true,
    });
  });

  afterEach(() => {
    if (originalWindow === undefined) {
      // @ts-expect-error restoring undefined window in node test environment
      delete globalThis.window;
    } else {
      Object.defineProperty(globalThis, 'window', {
        value: originalWindow,
        configurable: true,
        writable: true,
      });
    }
  });

  it('should validate severity, status, empty inputs, and oversized inputs', () => {
    const emptyRes = validateFindingInput(makeValidInput({ title: '   ', description: '' }));
    expect(emptyRes.valid).toBe(false);
    expect(emptyRes.errors.length).toBeGreaterThanOrEqual(2);

    const badEnum = validateFindingInput(
      makeValidInput({
        // @ts-expect-error testing invalid runtime severity
        severity: 'SuperCritical',
        // @ts-expect-error testing invalid runtime status
        status: 'Exploited',
      })
    );
    expect(badEnum.valid).toBe(false);

    const oversized = validateFindingInput(
      makeValidInput({ title: 'A'.repeat(MAX_SHORT_TEXT_LENGTH + 1) })
    );
    expect(oversized.valid).toBe(false);
  });

  it('should create, edit, delete findings and isolate data per scanId', () => {
    const res1 = createFinding('scan-A', makeValidInput({ title: 'Finding A\x00' }));
    expect(res1.success).toBe(true);
    expect(res1.finding?.title).toBe('Finding A');

    const res2 = createFinding('scan-B', makeValidInput({ title: 'Finding B' }));
    expect(res2.success).toBe(true);

    expect(getFindingsForScan('scan-A').length).toBe(1);
    expect(getFindingsForScan('scan-B').length).toBe(1);

    const upd = updateFinding(
      res1.finding!.id,
      'scan-A',
      makeValidInput({ title: 'Finding A Updated', status: 'In Progress' })
    );
    expect(upd.success).toBe(true);
    expect(upd.finding?.status).toBe('In Progress');

    // Cross-scan update must fail
    const crossUpd = updateFinding(
      res1.finding!.id,
      'scan-B',
      makeValidInput({ title: 'Cross Update' })
    );
    expect(crossUpd.success).toBe(false);

    // Delete finding A and verify scan-B remains untouched
    expect(deleteFinding(res1.finding!.id, 'scan-A')).toBe(true);
    expect(getFindingsForScan('scan-A').length).toBe(0);
    expect(getFindingsForScan('scan-B').length).toBe(1);
  });

  it('should safely ignore corrupted stored records and preserve Phase 3 annotations', () => {
    window.localStorage.setItem(
      'apv_security_findings',
      JSON.stringify([{ id: 'broken-record' }, 'not-an-object', null])
    );
    expect(getFindingsForScan('scan-A')).toEqual([]);

    const noteRes = addAnnotation('scan-A', 'host', '10.10.110.25', 'Manual note preserved.');
    expect(noteRes.success).toBe(true);

    const fRes = createFinding('scan-A', makeValidInput());
    expect(fRes.success).toBe(true);
    deleteFinding(fRes.finding!.id, 'scan-A');

    expect(getAnnotationsForTarget('scan-A', 'host', '10.10.110.25').length).toBe(1);
  });

  it('should resolve valid evidence references and flag missing/invalid references without fabricating', () => {
    const parsed = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parsed.data!, 'synthetic-lab.xml');
    const analysis = analyzeAttackPaths(session);
    const noteRes = addAnnotation(session.meta.id, 'host', '10.10.110.25', 'Checked SSH config.');
    const annotations = getAnnotationsForTarget(session.meta.id, 'host', '10.10.110.25');

    const refs = buildEvidenceRefsFromSelection(session, analysis, annotations, {
      hostIps: ['10.10.110.25'],
      serviceIds: ['10.10.110.25:tcp:22'],
      attackPathIds: [analysis.paths[0].id],
      annotationIds: [noteRes.annotation!.id],
    });

    expect(refs.length).toBe(5); // host + os + service + attack-path + annotation
    expect(refs.every((r) => r.isMissing === false)).toBe(true);

    // Now resolve invalid / missing host & service references
    const missingResolved = resolveEvidenceReferences(session, analysis, annotations, [
      {
        id: 'ref-bad-host',
        type: 'nmap-host',
        sourceLabel: 'Nmap XML · Host',
        hostIp: '198.51.100.99',
        summary: '',
      },
      {
        id: 'ref-bad-svc',
        type: 'nmap-service',
        sourceLabel: 'Nmap XML · Service',
        serviceId: '198.51.100.99:tcp:9999',
        summary: '',
      },
    ]);

    expect(missingResolved[0].isMissing).toBe(true);
    expect(missingResolved[0].summary).toContain('not present');
    expect(missingResolved[1].isMissing).toBe(true);
    expect(missingResolved[1].summary).toContain('not present');
  });
});
