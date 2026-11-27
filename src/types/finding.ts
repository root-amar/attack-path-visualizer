import { ConfidenceLevel, AttackPath } from './attack-path';
import { ScanMeta, DiscoveredHost, DiscoveredService } from './network';

export type FindingSeverity =
  | 'Critical'
  | 'High'
  | 'Medium'
  | 'Low'
  | 'Informational';

export type FindingStatus =
  | 'Open'
  | 'In Progress'
  | 'Resolved'
  | 'Accepted Risk'
  | 'Not Applicable';

export type FindingBasis =
  | 'scan-evidence'
  | 'analyst-observation'
  | 'combined';

export type EvidenceReferenceType =
  | 'nmap-host'
  | 'nmap-service'
  | 'nmap-os'
  | 'attack-path'
  | 'analyst-annotation';

export interface EvidenceReference {
  id: string;
  type: EvidenceReferenceType;
  sourceLabel: string;
  hostIp?: string;
  serviceId?: string;
  attackPathId?: string;
  annotationId?: string;
  summary: string;
  isMissing?: boolean;
}

export interface RemediationGuidance {
  recommendedAction: string;
  configurationChanges?: string;
  hardeningGuidance?: string;
  verificationSteps?: string;
}

export interface SecurityFinding {
  id: string;
  scanId: string;
  title: string;
  description: string;
  severity: FindingSeverity;
  severityJustification: string;
  confidence: ConfidenceLevel;
  status: FindingStatus;
  basis: FindingBasis;
  affectedHostIps: string[];
  affectedServiceIds: string[];
  relatedAttackPathIds: string[];
  evidenceRefs: EvidenceReference[];
  technicalImpact: string;
  businessImpact?: string;
  remediation: RemediationGuidance;
  analystObservations?: string;
  createdAt: string;
  updatedAt: string;
}

export interface FindingInput {
  title: string;
  description: string;
  severity: FindingSeverity;
  severityJustification: string;
  confidence: ConfidenceLevel;
  status: FindingStatus;
  basis: FindingBasis;
  affectedHostIps: string[];
  affectedServiceIds: string[];
  relatedAttackPathIds: string[];
  evidenceRefs: EvidenceReference[];
  technicalImpact: string;
  businessImpact?: string;
  remediation: RemediationGuidance;
  analystObservations?: string;
}

export interface AssessmentReportMetadata {
  reportTitle: string;
  assessmentName: string;
  clientName?: string;
  analystName?: string;
  assessmentDate: string;
  scopeSummary?: string;
}

export interface AssessmentReport {
  metadata: AssessmentReportMetadata;
  generatedAt: string;
  scanMeta: ScanMeta;
  isSyntheticSample: boolean;
  executiveSummary: {
    overview: string;
    totalHosts: number;
    upHosts: number;
    openServicesCount: number;
    findingsCount: number;
    severityDistribution: Record<FindingSeverity, number>;
    statusDistribution: Record<FindingStatus, number>;
    keyObservations: string[];
    limitations: string[];
  };
  technicalAssessment: {
    scope: string;
    methodology: string;
    hosts: DiscoveredHost[];
    openServices: DiscoveredService[];
    attackPaths: AttackPath[];
    findings: SecurityFinding[];
  };
  conclusion: {
    summary: string;
    unresolvedFindings: SecurityFinding[];
    recommendedNextSteps: string[];
    limitationsAndAssumptions: string[];
  };
}
