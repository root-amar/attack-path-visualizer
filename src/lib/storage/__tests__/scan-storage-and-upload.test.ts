import fs from 'node:fs';
import path from 'node:path';
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { parseNmapXml } from '@/lib/parser/nmap-parser';
import { normalizeNmapScan } from '@/lib/parser/normalizer';
import { analyzeAttackPaths } from '@/lib/analysis/attack-path-analyzer';
import {
  MAX_NMAP_XML_BYTES,
  validateXmlUploadFile,
  importNmapXmlToSession,
} from '@/lib/parser/xml-upload';
import {
  getStoredScans,
  saveScanSession,
  deleteScanSession,
  getActiveScanId,
  resolvePostDeleteSession,
} from '@/lib/storage/scan-storage';
import {
  addAnnotation,
  getAllAnnotations,
  getAnnotationsForTarget,
} from '@/lib/storage/annotation-storage';
import {
  createFinding,
  getAllFindings,
  getFindingsForScan,
} from '@/lib/storage/finding-storage';
import { SYNTHETIC_LAB_SCAN_XML } from '@/lib/fixtures/sample-scans';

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

function makeSampleFinding(title: string) {
  return {
    title,
    description: 'OpenSSH listener observed in synthetic lab scan.',
    severity: 'Medium' as const,
    severityJustification: 'Exposed remote administration service requires access review.',
    confidence: 'High' as const,
    status: 'Open' as const,
    basis: 'scan-evidence' as const,
    affectedHostIps: ['10.10.110.25'],
    affectedServiceIds: ['10.10.110.25:tcp:22'],
    relatedAttackPathIds: [],
    evidenceRefs: [],
    technicalImpact: 'Remote login interface exposed.',
    remediation: { recommendedAction: 'Restrict SSH access.' },
  };
}

describe('Upload Validation, Storage Safety & Scan Deletion Cleanup', () => {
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

  it('rejects oversized (>50MB), empty, and non-XML files via metadata before reading contents', () => {
    const oversized = validateXmlUploadFile({
      name: 'huge-scan.xml',
      size: MAX_NMAP_XML_BYTES + 1,
    });
    expect(oversized.valid).toBe(false);
    if (!oversized.valid) {
      expect(oversized.error).toContain('50MB');
    }

    const empty = validateXmlUploadFile({ name: 'empty.xml', size: 0 });
    expect(empty.valid).toBe(false);

    const wrongExt = validateXmlUploadFile({ name: 'scan.json', size: 1024 });
    expect(wrongExt.valid).toBe(false);

    const validUpperExt = validateXmlUploadFile({ name: 'LAB-SCAN.XML', size: 4096 });
    expect(validUpperExt.valid).toBe(true);
  });

  it('reports failure and avoids partial state when localStorage persistence fails', () => {
    const baseline = normalizeNmapScan(parseNmapXml(SYNTHETIC_LAB_SCAN_XML).data!, 'baseline.xml');
    expect(saveScanSession(baseline)).toBe(true);
    const snapshotScans = window.localStorage.getItem('apv_imported_scans');
    const snapshotActive = window.localStorage.getItem('apv_active_scan_id');

    const originalSetItem = window.localStorage.setItem.bind(window.localStorage);
    window.localStorage.setItem = (key: string, value: string) => {
      if (key === 'apv_imported_scans') {
        throw new Error('QuotaExceededError');
      }
      originalSetItem(key, value);
    };

    const res = importNmapXmlToSession(SYNTHETIC_LAB_SCAN_XML, 'new-scan.xml');
    expect(res.success).toBe(false);
    if (!res.success) {
      expect(res.error).toContain('Failed to save scan session');
    }

    // Existing storage must remain intact
    expect(window.localStorage.getItem('apv_imported_scans')).toBe(snapshotScans);
    expect(window.localStorage.getItem('apv_active_scan_id')).toBe(snapshotActive);

    // Also verify rollback if apv_active_scan_id fails after apv_imported_scans succeeded
    window.localStorage.setItem = (key: string, value: string) => {
      if (key === 'apv_active_scan_id') {
        throw new Error('QuotaExceededError');
      }
      originalSetItem(key, value);
    };
    const res2 = importNmapXmlToSession(SYNTHETIC_LAB_SCAN_XML, 'rollback-scan.xml');
    expect(res2.success).toBe(false);
    expect(window.localStorage.getItem('apv_imported_scans')).toBe(snapshotScans);
    expect(window.localStorage.getItem('apv_active_scan_id')).toBe(snapshotActive);
  });

  it('clears active scan state cleanly when deleting the final stored scan', () => {
    const res = importNmapXmlToSession(SYNTHETIC_LAB_SCAN_XML, 'final-scan.xml');
    expect(res.success).toBe(true);
    if (!res.success) return;

    const scanId = res.session.meta.id;
    expect(getActiveScanId()).toBe(scanId);

    expect(deleteScanSession(scanId)).toBe(true);
    expect(getStoredScans()).toEqual([]);
    expect(getActiveScanId()).toBeNull();

    const nextActive = resolvePostDeleteSession(scanId, scanId, getStoredScans(), getActiveScanId());
    expect(nextActive).toBeNull();
  });

  it('deletes scan-associated findings and annotations without touching unrelated scans', () => {
    const sessionA = normalizeNmapScan(parseNmapXml(SYNTHETIC_LAB_SCAN_XML).data!, 'scan-a.xml');
    const sessionB = {
      ...normalizeNmapScan(parseNmapXml(SYNTHETIC_LAB_SCAN_XML).data!, 'scan-b.xml'),
      meta: {
        ...sessionA.meta,
        id: 'scan-B-distinct-id',
        fileName: 'scan-b.xml',
      },
    };

    expect(saveScanSession(sessionA)).toBe(true);
    expect(saveScanSession(sessionB)).toBe(true);

    expect(addAnnotation(sessionA.meta.id, 'host', '10.10.110.25', 'Note for scan A').success).toBe(true);
    expect(addAnnotation(sessionB.meta.id, 'host', '10.10.110.25', 'Note for scan B').success).toBe(true);

    expect(createFinding(sessionA.meta.id, makeSampleFinding('Finding A')).success).toBe(true);
    expect(createFinding(sessionB.meta.id, makeSampleFinding('Finding B')).success).toBe(true);

    expect(deleteScanSession(sessionA.meta.id)).toBe(true);

    // Scan A data cleaned up
    expect(getStoredScans().map((s) => s.meta.id)).toEqual([sessionB.meta.id]);
    expect(getAnnotationsForTarget(sessionA.meta.id, 'host', '10.10.110.25')).toEqual([]);
    expect(getFindingsForScan(sessionA.meta.id)).toEqual([]);

    // Scan B data preserved
    expect(getActiveScanId()).toBe(sessionB.meta.id);
    expect(getAnnotationsForTarget(sessionB.meta.id, 'host', '10.10.110.25').length).toBe(1);
    expect(getFindingsForScan(sessionB.meta.id).length).toBe(1);
    expect(getAllAnnotations().length).toBe(1);
    expect(getAllFindings().length).toBe(1);
  });

  it('rolls back all four storage keys if scan deletion fails during finding cleanup', () => {
    const baseParsed = parseNmapXml(SYNTHETIC_LAB_SCAN_XML).data!;
    const sessionBBase = normalizeNmapScan(baseParsed, 'scan-b.xml');
    const sessionB = {
      ...sessionBBase,
      meta: {
        ...sessionBBase.meta,
        id: 'scan-B-preserved-id',
        fileName: 'scan-b.xml',
      },
    };
    const sessionABase = normalizeNmapScan(baseParsed, 'scan-a.xml');
    const sessionA = {
      ...sessionABase,
      meta: {
        ...sessionABase.meta,
        id: 'scan-A-rollback-id',
        fileName: 'scan-a.xml',
      },
    };

    // Save B then A so A is active and deleting A must update both apv_imported_scans and apv_active_scan_id
    expect(saveScanSession(sessionB)).toBe(true);
    expect(saveScanSession(sessionA)).toBe(true);
    expect(getActiveScanId()).toBe(sessionA.meta.id);

    expect(addAnnotation(sessionA.meta.id, 'host', '10.10.110.25', 'Note for scan A').success).toBe(true);
    expect(addAnnotation(sessionB.meta.id, 'host', '10.10.110.25', 'Note for scan B').success).toBe(true);

    expect(createFinding(sessionA.meta.id, makeSampleFinding('Finding A')).success).toBe(true);
    expect(createFinding(sessionB.meta.id, makeSampleFinding('Finding B')).success).toBe(true);

    const snapshotScans = window.localStorage.getItem('apv_imported_scans');
    const snapshotActive = window.localStorage.getItem('apv_active_scan_id');
    const snapshotAnnotations = window.localStorage.getItem('apv_analyst_annotations');
    const snapshotFindings = window.localStorage.getItem('apv_security_findings');

    const originalSetItem = window.localStorage.setItem.bind(window.localStorage);
    window.localStorage.setItem = (key: string, value: string) => {
      if (key === 'apv_security_findings') {
        throw new Error('QuotaExceededError');
      }
      originalSetItem(key, value);
    };

    expect(deleteScanSession(sessionA.meta.id)).toBe(false);

    // All four storage keys must match their exact pre-delete snapshots
    expect(window.localStorage.getItem('apv_imported_scans')).toBe(snapshotScans);
    expect(window.localStorage.getItem('apv_active_scan_id')).toBe(snapshotActive);
    expect(window.localStorage.getItem('apv_analyst_annotations')).toBe(snapshotAnnotations);
    expect(window.localStorage.getItem('apv_security_findings')).toBe(snapshotFindings);

    // Both target and unrelated scan data must remain intact
    expect(getActiveScanId()).toBe(sessionA.meta.id);
    expect(getStoredScans().map((s) => s.meta.id)).toEqual([sessionA.meta.id, sessionB.meta.id]);
    expect(getAnnotationsForTarget(sessionA.meta.id, 'host', '10.10.110.25').length).toBe(1);
    expect(getAnnotationsForTarget(sessionB.meta.id, 'host', '10.10.110.25').length).toBe(1);
    expect(getFindingsForScan(sessionA.meta.id).length).toBe(1);
    expect(getFindingsForScan(sessionB.meta.id).length).toBe(1);
  });

  it('parses and analyzes the standalone examples/synthetic-lab-scan.xml file cleanly', () => {
    const examplePath = path.resolve(process.cwd(), 'examples', 'synthetic-lab-scan.xml');
    const xmlContent = fs.readFileSync(examplePath, 'utf8');

    const metaCheck = validateXmlUploadFile({
      name: 'synthetic-lab-scan.xml',
      size: Buffer.byteLength(xmlContent, 'utf8'),
    });
    expect(metaCheck.valid).toBe(true);

    const parsed = parseNmapXml(xmlContent);
    expect(parsed.success).toBe(true);
    expect(parsed.data).toBeDefined();

    const session = normalizeNmapScan(parsed.data!, 'synthetic-lab-scan.xml');
    expect(session.hosts.length).toBe(3);
    expect(session.stats.upHosts).toBe(3);
    expect(session.stats.openPortsCount).toBe(11);

    const analysis = analyzeAttackPaths(session);
    expect(analysis.paths.length).toBe(7);
  });
});
