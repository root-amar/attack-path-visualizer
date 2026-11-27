import {
  FindingSeverity,
  FindingStatus,
  FindingBasis,
  FindingInput,
  SecurityFinding,
} from '@/types/finding';
import { ConfidenceLevel } from '@/types/attack-path';

export const FINDING_SEVERITIES: FindingSeverity[] = [
  'Critical',
  'High',
  'Medium',
  'Low',
  'Informational',
];

export const FINDING_STATUSES: FindingStatus[] = [
  'Open',
  'In Progress',
  'Resolved',
  'Accepted Risk',
  'Not Applicable',
];

export const FINDING_BASES: FindingBasis[] = [
  'scan-evidence',
  'analyst-observation',
  'combined',
];

export const CONFIDENCE_LEVELS: ConfidenceLevel[] = [
  'High',
  'Medium',
  'Low',
  'Insufficient Evidence',
];

export const MAX_SHORT_TEXT_LENGTH = 200;
export const MAX_LONG_TEXT_LENGTH = 4000;

/**
 * Strips unsafe ASCII control characters while preserving tabs and newlines.
 */
export function sanitizePlainText(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  return raw.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '').trim();
}

export function isValidSeverity(val: unknown): val is FindingSeverity {
  return typeof val === 'string' && FINDING_SEVERITIES.includes(val as FindingSeverity);
}

export function isValidStatus(val: unknown): val is FindingStatus {
  return typeof val === 'string' && FINDING_STATUSES.includes(val as FindingStatus);
}

export function isValidBasis(val: unknown): val is FindingBasis {
  return typeof val === 'string' && FINDING_BASES.includes(val as FindingBasis);
}

export function isValidConfidence(val: unknown): val is ConfidenceLevel {
  return typeof val === 'string' && CONFIDENCE_LEVELS.includes(val as ConfidenceLevel);
}

export function validateFindingInput(input: FindingInput): {
  valid: boolean;
  sanitized?: FindingInput;
  errors: string[];
} {
  const errors: string[] = [];

  const title = sanitizePlainText(input.title);
  const description = sanitizePlainText(input.description);
  const severityJustification = sanitizePlainText(input.severityJustification);
  const technicalImpact = sanitizePlainText(input.technicalImpact);
  const businessImpact = sanitizePlainText(input.businessImpact);
  const analystObservations = sanitizePlainText(input.analystObservations);

  const recommendedAction = sanitizePlainText(input.remediation?.recommendedAction);
  const configurationChanges = sanitizePlainText(input.remediation?.configurationChanges);
  const hardeningGuidance = sanitizePlainText(input.remediation?.hardeningGuidance);
  const verificationSteps = sanitizePlainText(input.remediation?.verificationSteps);

  if (!title) {
    errors.push('Finding title is required.');
  } else if (title.length > MAX_SHORT_TEXT_LENGTH) {
    errors.push(`Finding title must not exceed ${MAX_SHORT_TEXT_LENGTH} characters.`);
  }

  if (!description) {
    errors.push('Finding description is required.');
  } else if (description.length > MAX_LONG_TEXT_LENGTH) {
    errors.push(`Finding description must not exceed ${MAX_LONG_TEXT_LENGTH} characters.`);
  }

  if (!isValidSeverity(input.severity)) {
    errors.push('Invalid finding severity level.');
  }

  if (!severityJustification) {
    errors.push('Severity justification is required (do not rely on open ports alone).');
  } else if (severityJustification.length > MAX_LONG_TEXT_LENGTH) {
    errors.push(`Severity justification must not exceed ${MAX_LONG_TEXT_LENGTH} characters.`);
  }

  if (!isValidStatus(input.status)) {
    errors.push('Invalid finding status.');
  }

  if (!isValidConfidence(input.confidence)) {
    errors.push('Invalid confidence level.');
  }

  if (!isValidBasis(input.basis)) {
    errors.push('Invalid evidence basis.');
  }

  if (!technicalImpact) {
    errors.push('Technical impact is required.');
  } else if (technicalImpact.length > MAX_LONG_TEXT_LENGTH) {
    errors.push(`Technical impact must not exceed ${MAX_LONG_TEXT_LENGTH} characters.`);
  }

  if (!recommendedAction) {
    errors.push('Remediation recommended action is required.');
  } else if (recommendedAction.length > MAX_LONG_TEXT_LENGTH) {
    errors.push(`Remediation recommended action must not exceed ${MAX_LONG_TEXT_LENGTH} characters.`);
  }

  if (businessImpact.length > MAX_LONG_TEXT_LENGTH) {
    errors.push(`Business impact must not exceed ${MAX_LONG_TEXT_LENGTH} characters.`);
  }

  if (analystObservations.length > MAX_LONG_TEXT_LENGTH) {
    errors.push(`Analyst observations must not exceed ${MAX_LONG_TEXT_LENGTH} characters.`);
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }

  const sanitized: FindingInput = {
    title,
    description,
    severity: input.severity,
    severityJustification,
    confidence: input.confidence,
    status: input.status,
    basis: input.basis,
    affectedHostIps: Array.from(
      new Set((input.affectedHostIps || []).map((ip) => sanitizePlainText(ip)).filter(Boolean))
    ),
    affectedServiceIds: Array.from(
      new Set((input.affectedServiceIds || []).map((id) => sanitizePlainText(id)).filter(Boolean))
    ),
    relatedAttackPathIds: Array.from(
      new Set((input.relatedAttackPathIds || []).map((id) => sanitizePlainText(id)).filter(Boolean))
    ),
    evidenceRefs: Array.isArray(input.evidenceRefs) ? input.evidenceRefs : [],
    technicalImpact,
    businessImpact: businessImpact || undefined,
    remediation: {
      recommendedAction,
      configurationChanges: configurationChanges || undefined,
      hardeningGuidance: hardeningGuidance || undefined,
      verificationSteps: verificationSteps || undefined,
    },
    analystObservations: analystObservations || undefined,
  };

  return { valid: true, sanitized, errors: [] };
}

/**
 * Runtime type-guard for persisted SecurityFinding records read from localStorage.
 */
export function isValidStoredFinding(record: unknown): record is SecurityFinding {
  if (!record || typeof record !== 'object') return false;
  const f = record as Record<string, unknown>;
  return (
    typeof f.id === 'string' &&
    f.id.length > 0 &&
    typeof f.scanId === 'string' &&
    f.scanId.length > 0 &&
    typeof f.title === 'string' &&
    f.title.length > 0 &&
    typeof f.description === 'string' &&
    isValidSeverity(f.severity) &&
    isValidStatus(f.status) &&
    isValidConfidence(f.confidence) &&
    isValidBasis(f.basis) &&
    Array.isArray(f.affectedHostIps) &&
    Array.isArray(f.affectedServiceIds) &&
    Array.isArray(f.relatedAttackPathIds) &&
    Array.isArray(f.evidenceRefs) &&
    typeof f.technicalImpact === 'string' &&
    typeof f.remediation === 'object' &&
    f.remediation !== null &&
    typeof (f.remediation as Record<string, unknown>).recommendedAction === 'string' &&
    typeof f.createdAt === 'string' &&
    typeof f.updatedAt === 'string'
  );
}
