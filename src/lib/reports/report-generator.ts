import { ScanSession } from '@/types/network';
import { AttackPathAnalysisResult, AnalystAnnotation } from '@/types/attack-path';
import {
  AssessmentReport,
  AssessmentReportMetadata,
  FindingSeverity,
  FindingStatus,
  SecurityFinding,
} from '@/types/finding';
import { resolveEvidenceReferences } from '@/lib/findings/evidence-resolver';
import { sanitizePlainText } from '@/lib/findings/finding-validation';

export function isSyntheticScanSession(session: ScanSession): boolean {
  return Boolean(session.meta.fileName?.toLowerCase().includes('synthetic'));
}

export function createEmptySeverityDistribution(): Record<FindingSeverity, number> {
  return {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Informational: 0,
  };
}

export function createEmptyStatusDistribution(): Record<FindingStatus, number> {
  return {
    Open: 0,
    'In Progress': 0,
    Resolved: 0,
    'Accepted Risk': 0,
    'Not Applicable': 0,
  };
}

/**
 * Generates a structured AssessmentReport strictly from verified ScanSession data,
 * Phase 3 attack-surface candidates, and analyst-documented findings.
 */
export function buildAssessmentReport(
  session: ScanSession,
  analysis: AttackPathAnalysisResult,
  findings: SecurityFinding[],
  annotations: AnalystAnnotation[],
  metadataInput: AssessmentReportMetadata
): AssessmentReport {
  const isSyntheticSample = isSyntheticScanSession(session);

  const metadata: AssessmentReportMetadata = {
    reportTitle:
      sanitizePlainText(metadataInput.reportTitle) ||
      'Network Attack Surface & Security Assessment Report',
    assessmentName:
      sanitizePlainText(metadataInput.assessmentName) ||
      session.meta.fileName ||
      'Nmap XML Assessment',
    clientName: sanitizePlainText(metadataInput.clientName) || undefined,
    analystName: sanitizePlainText(metadataInput.analystName) || undefined,
    assessmentDate:
      sanitizePlainText(metadataInput.assessmentDate) ||
      session.meta.startTime ||
      session.meta.importedAt,
    scopeSummary: sanitizePlainText(metadataInput.scopeSummary) || undefined,
  };

  const severityDistribution = createEmptySeverityDistribution();
  const statusDistribution = createEmptyStatusDistribution();

  const resolvedFindings: SecurityFinding[] = findings.map((finding) => {
    severityDistribution[finding.severity] += 1;
    statusDistribution[finding.status] += 1;
    return {
      ...finding,
      evidenceRefs: resolveEvidenceReferences(
        session,
        analysis,
        annotations,
        finding.evidenceRefs
      ),
    };
  });

  const openServices = session.hosts.flatMap((h) =>
    h.services.filter((s) => s.state === 'open')
  );

  const keyObservations: string[] = [];
  if (session.hosts.length === 0) {
    keyObservations.push('The imported Nmap XML document contains zero discovered hosts.');
  } else {
    keyObservations.push(
      `Scan telemetry covers ${session.stats.totalHosts} host(s), of which ${session.stats.upHosts} responded as "up" with ${session.stats.openPortsCount} open port(s) and ${session.stats.filteredPortsCount} filtered port(s).`
    );
    if (analysis.paths.length > 0) {
      keyObservations.push(
        `Phase 3 analysis identified ${analysis.paths.length} evidence-backed attack-surface candidate(s) requiring manual verification.`
      );
    }
    if (resolvedFindings.length > 0) {
      const activeCount = statusDistribution.Open + statusDistribution['In Progress'];
      keyObservations.push(
        `Analyst documented ${resolvedFindings.length} finding(s) (${activeCount} currently Open or In Progress).`
      );
    } else {
      keyObservations.push(
        'No analyst security findings have been documented for this scan session yet.'
      );
    }
  }

  const limitations: string[] = [
    'Findings and topology are derived strictly from passive client-side inspection of imported Nmap XML telemetry and analyst-entered records.',
    'Nmap port and banner discovery alone does not confirm exploitability, authentication strength, or patch status.',
    'Direct host-to-host lateral movement paths are not inferred without explicit routing or credential evidence.',
  ];
  if (isSyntheticSample) {
    limitations.unshift(
      'SYNTHETIC LAB DATA: This report is generated from the built-in synthetic lab fixture for demonstration/testing and does not represent a live target.'
    );
  }

  const unresolvedFindings = resolvedFindings.filter(
    (f) => f.status === 'Open' || f.status === 'In Progress'
  );

  const recommendedNextSteps: string[] = [];
  if (unresolvedFindings.length > 0) {
    recommendedNextSteps.push(
      `Prioritize remediation and post-fix verification for ${unresolvedFindings.length} unresolved finding(s), starting with highest-severity items.`
    );
  }
  if (analysis.paths.length > 0) {
    recommendedNextSteps.push(
      'Perform authorized manual service/configuration verification for documented attack-surface candidates where confidence or version telemetry is incomplete.'
    );
  }
  if (recommendedNextSteps.length === 0) {
    recommendedNextSteps.push(
      'Import complete Nmap service/version (-sV) or authorized manual verification evidence if deeper assessment coverage is required.'
    );
  }

  const overview = isSyntheticSample
    ? `Assessment summary generated from the synthetic lab Nmap XML fixture (${session.meta.fileName || 'synthetic-lab.xml'}).`
    : `Assessment summary derived from imported Nmap XML scan (${session.meta.fileName || 'scan.xml'}) covering ${session.stats.totalHosts} host(s) and ${resolvedFindings.length} documented finding(s).`;

  return {
    metadata,
    generatedAt: new Date().toISOString(),
    scanMeta: session.meta,
    isSyntheticSample,
    executiveSummary: {
      overview,
      totalHosts: session.stats.totalHosts,
      upHosts: session.stats.upHosts,
      openServicesCount: openServices.length,
      findingsCount: resolvedFindings.length,
      severityDistribution,
      statusDistribution,
      keyObservations,
      limitations,
    },
    technicalAssessment: {
      scope:
        metadata.scopeSummary ||
        (session.meta.args
          ? `Nmap command scope: ${session.meta.args}`
          : 'Imported Nmap XML target scope'),
      methodology:
        'Read-only analysis of Nmap XML discovery output, Phase 3 evidence-based attack-surface categorization, and analyst-verified finding documentation.',
      hosts: session.hosts,
      openServices,
      attackPaths: analysis.paths,
      findings: resolvedFindings,
    },
    conclusion: {
      summary:
        resolvedFindings.length === 0
          ? 'No security findings have been recorded against the imported scan telemetry.'
          : `${resolvedFindings.length} finding(s) documented across the assessed scope; ${unresolvedFindings.length} remain Open or In Progress.`,
      unresolvedFindings,
      recommendedNextSteps,
      limitationsAndAssumptions: limitations,
    },
  };
}

export function serializeReportToJson(report: AssessmentReport): string {
  return JSON.stringify(report, null, 2);
}
