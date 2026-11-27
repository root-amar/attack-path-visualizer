import { ScanSession } from './network';
import { AnalystAnnotation } from './attack-path';
import { SecurityFinding, AssessmentReportMetadata } from './finding';

export const ASSESSMENT_BACKUP_SCHEMA_VERSION = 1;

export interface AssessmentBackupV1 {
  schemaVersion: 1;
  sourceApp: 'attack-path-visualizer';
  exportedAt: string;
  scanSession: ScanSession;
  annotations: AnalystAnnotation[];
  findings: SecurityFinding[];
  reportMetadata?: Partial<AssessmentReportMetadata>;
}
