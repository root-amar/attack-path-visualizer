export type ConfidenceLevel = 'High' | 'Medium' | 'Low' | 'Insufficient Evidence';

export type AnalysisStatus =
  | 'Candidate Surface'
  | 'Requires Verification'
  | 'Insufficient Evidence';

export type EvidenceKind =
  | 'host-status'
  | 'open-port'
  | 'filtered-port'
  | 'service-banner'
  | 'os-fingerprint'
  | 'network-distance';

export interface ScanEvidenceItem {
  id: string;
  kind: EvidenceKind;
  source: 'nmap-xml';
  hostIp: string;
  serviceId?: string;
  summary: string;
  rawDetail?: string;
}

export interface AttackPathStep {
  stepNumber: number;
  title: string;
  observation: string;
  analyticalRelevance: string;
  hostIp: string;
  serviceId?: string;
  evidenceIds: string[];
}

export interface AttackPath {
  id: string;
  title: string;
  category:
    | 'remote-administration'
    | 'identity-directory'
    | 'web-application'
    | 'database-exposure'
    | 'network-service';
  startingHostIp: string;
  startingHostname?: string;
  relatedHostIps: string[];
  relatedServiceIds: string[];
  steps: AttackPathStep[];
  evidence: ScanEvidenceItem[];
  relevance: string;
  confidence: ConfidenceLevel;
  confidenceJustification: string;
  limitations: string[];
  missingEvidence: string[];
  status: AnalysisStatus;
}

export interface UnmatchedHostReport {
  hostIp: string;
  hostname?: string;
  reason: string;
}

export interface AttackPathAnalysisResult {
  scanId: string;
  generatedAt: string;
  paths: AttackPath[];
  unmatchedHosts: UnmatchedHostReport[];
  methodologyNote: string;
}

export type AnnotationTargetType = 'host' | 'service' | 'path';

export interface AnalystAnnotation {
  id: string;
  scanId: string;
  targetType: AnnotationTargetType;
  targetId: string;
  content: string;
  createdAt: string;
  updatedAt: string;
}
