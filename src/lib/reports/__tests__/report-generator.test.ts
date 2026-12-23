import { describe, it, expect } from 'vitest';
import { parseNmapXml } from '@/lib/parser/nmap-parser';
import { normalizeNmapScan } from '@/lib/parser/normalizer';
import { analyzeAttackPaths } from '@/lib/analysis/attack-path-analyzer';
import { buildEvidenceRefsFromSelection } from '@/lib/findings/evidence-resolver';
import {
  buildAssessmentReport,
  serializeReportToJson,
} from '@/lib/reports/report-generator';
import { SYNTHETIC_LAB_SCAN_XML, EMPTY_HOSTS_XML } from '@/lib/fixtures/sample-scans';
import { SecurityFinding } from '@/types/finding';

describe('Phase 4: Assessment Report Generator & Export', () => {
  it('should generate an accurate report with severity counts, resolved evidence, and synthetic label', () => {
    const parsed = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parsed.data!, 'synthetic-authorized-lab-scan.xml');
    const analysis = analyzeAttackPaths(session);

    const refs = buildEvidenceRefsFromSelection(session, analysis, [], {
      hostIps: ['10.10.110.25'],
      serviceIds: ['10.10.110.25:tcp:22'],
    });

    const findings: SecurityFinding[] = [
      {
        id: 'FND-1',
        scanId: session.meta.id,
        title: 'SSH Service Exposed',
        description: 'OpenSSH 8.9p1 observed on TCP/22.',
        severity: 'Medium',
        severityJustification: 'Administrative listener exposed to subnet.',
        confidence: 'High',
        status: 'Open',
        basis: 'scan-evidence',
        affectedHostIps: ['10.10.110.25'],
        affectedServiceIds: ['10.10.110.25:tcp:22'],
        relatedAttackPathIds: [],
        evidenceRefs: refs,
        technicalImpact: 'Remote administrative access surface exposed.',
        remediation: {
          recommendedAction: 'Restrict SSH source IPs.',
        },
        createdAt: '2026-01-01T00:00:00Z',
        updatedAt: '2026-01-01T00:00:00Z',
      },
      {
        id: 'FND-2',
        scanId: session.meta.id,
        title: 'TLS Configuration Review Recommended',
        description: 'HTTPS listener on TCP/443 requires cipher verification.',
        severity: 'Informational',
        severityJustification: 'Informational observation pending manual TLS check.',
        confidence: 'Medium',
        status: 'Resolved',
        basis: 'analyst-observation',
        affectedHostIps: ['10.10.110.25'],
        affectedServiceIds: ['10.10.110.25:tcp:443'],
        relatedAttackPathIds: [],
        evidenceRefs: [],
        technicalImpact: 'Potential weak TLS cipher support if unhardened.',
        remediation: {
          recommendedAction: 'Verify TLS 1.2/1.3 only.',
        },
        createdAt: '2026-01-01T00:00:00Z',
        updatedAt: '2026-01-01T00:00:00Z',
      },
    ];

    const report = buildAssessmentReport(session, analysis, findings, [], {
      reportTitle: 'Lab Assessment Report',
      assessmentName: 'Corp Lab Subnet',
      assessmentDate: '2026-11-27',
    });

    expect(report.isSyntheticSample).toBe(true);
    expect(report.metadata.clientName).toBeUndefined();
    expect(report.metadata.analystName).toBeUndefined();
    expect(report.executiveSummary.totalHosts).toBe(3);
    expect(report.executiveSummary.openServicesCount).toBe(11);
    expect(report.executiveSummary.findingsCount).toBe(2);
    expect(report.executiveSummary.severityDistribution.Medium).toBe(1);
    expect(report.executiveSummary.severityDistribution.Informational).toBe(1);
    expect(report.executiveSummary.severityDistribution.Critical).toBe(0);
    expect(report.conclusion.unresolvedFindings.length).toBe(1);
    expect(report.executiveSummary.limitations[0]).toContain('SYNTHETIC LAB DATA');

    const json = serializeReportToJson(report);
    expect(json).not.toMatch(/Phase\s+[0-9]/i);
    const reparsed = JSON.parse(json);
    expect(reparsed.metadata.reportTitle).toBe('Lab Assessment Report');
    expect(reparsed.technicalAssessment.findings.length).toBe(2);
  });

  it('should handle empty assessments cleanly without inventing findings or hosts', () => {
    const parsed = parseNmapXml(EMPTY_HOSTS_XML);
    const session = normalizeNmapScan(parsed.data!, 'empty-scan.xml');
    const analysis = analyzeAttackPaths(session);

    const report = buildAssessmentReport(session, analysis, [], [], {
      reportTitle: 'Empty Assessment',
      assessmentName: 'Empty Scan',
      assessmentDate: '2026-11-27',
    });

    expect(report.isSyntheticSample).toBe(false);
    expect(report.executiveSummary.totalHosts).toBe(0);
    expect(report.executiveSummary.findingsCount).toBe(0);
    expect(report.technicalAssessment.findings).toEqual([]);
    expect(report.conclusion.unresolvedFindings).toEqual([]);
  });
});
