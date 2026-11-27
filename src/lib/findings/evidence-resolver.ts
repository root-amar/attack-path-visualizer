import { ScanSession } from '@/types/network';
import { AttackPathAnalysisResult, AnalystAnnotation } from '@/types/attack-path';
import { EvidenceReference } from '@/types/finding';

/**
 * Resolves stored or candidate EvidenceReference entries against the authentic ScanSession,
 * Phase 3 AttackPathAnalysisResult, and AnalystAnnotations.
 * Never fabricates missing host, service, path, or annotation details.
 */
export function resolveEvidenceReferences(
  session: ScanSession,
  analysis: AttackPathAnalysisResult,
  annotations: AnalystAnnotation[],
  refs: EvidenceReference[]
): EvidenceReference[] {
  const hostMap = new Map(session.hosts.map((h) => [h.ip, h]));
  const serviceMap = new Map<string, (typeof session.hosts)[0]['services'][0]>();
  for (const h of session.hosts) {
    for (const s of h.services) {
      serviceMap.set(s.id, s);
    }
  }
  const pathMap = new Map(analysis.paths.map((p) => [p.id, p]));
  const annotationMap = new Map(annotations.map((a) => [a.id, a]));

  return refs.map((ref) => {
    if (ref.type === 'nmap-host' && ref.hostIp) {
      const host = hostMap.get(ref.hostIp);
      if (!host) {
        return {
          ...ref,
          isMissing: true,
          summary: `Referenced host ${ref.hostIp} is not present in the active scan.`,
        };
      }
      return {
        ...ref,
        isMissing: false,
        sourceLabel: 'Nmap XML · Host',
        summary: `Host ${host.ip}${host.primaryHostname ? ` (${host.primaryHostname})` : ''} — status: ${host.status}${
          host.statusReason ? ` (${host.statusReason})` : ''
        }`,
      };
    }

    if (ref.type === 'nmap-os' && ref.hostIp) {
      const host = hostMap.get(ref.hostIp);
      if (!host || !host.osGuess) {
        return {
          ...ref,
          isMissing: true,
          summary: `OS fingerprint for ${ref.hostIp} is not available in the active scan.`,
        };
      }
      return {
        ...ref,
        isMissing: false,
        sourceLabel: 'Nmap XML · OS Fingerprint',
        summary: `${host.ip} OS: ${host.osGuess.name} (${host.osGuess.accuracy}% accuracy)`,
      };
    }

    if (ref.type === 'nmap-service' && ref.serviceId) {
      const svc = serviceMap.get(ref.serviceId);
      if (!svc) {
        return {
          ...ref,
          isMissing: true,
          summary: `Referenced service ${ref.serviceId} is not present in the active scan.`,
        };
      }
      const banner = [svc.product, svc.version].filter(Boolean).join(' ');
      return {
        ...ref,
        isMissing: false,
        hostIp: svc.hostIp,
        sourceLabel: 'Nmap XML · Service',
        summary: `${svc.hostIp} ${svc.port}/${svc.protocol} (${svc.state}) — ${svc.serviceName}${
          banner ? ` [${banner}]` : ''
        }`,
      };
    }

    if (ref.type === 'attack-path' && ref.attackPathId) {
      const path = pathMap.get(ref.attackPathId);
      if (!path) {
        return {
          ...ref,
          isMissing: true,
          summary: `Referenced attack-surface candidate (${ref.attackPathId}) not found in active analysis.`,
        };
      }
      return {
        ...ref,
        isMissing: false,
        hostIp: path.startingHostIp,
        sourceLabel: 'Phase 3 · Attack-Surface Candidate',
        summary: `${path.title} (Evidence Confidence: ${path.confidence})`,
      };
    }

    if (ref.type === 'analyst-annotation' && ref.annotationId) {
      const note = annotationMap.get(ref.annotationId);
      if (!note) {
        return {
          ...ref,
          isMissing: true,
          summary: `Referenced analyst note (${ref.annotationId}) is no longer stored.`,
        };
      }
      return {
        ...ref,
        isMissing: false,
        sourceLabel: 'Analyst Note (Local)',
        summary: note.content,
      };
    }

    return {
      ...ref,
      isMissing: true,
      summary: ref.summary || 'Unresolved or incomplete evidence reference.',
    };
  });
}

/**
 * Builds traceable EvidenceReference objects from selected host IPs, service IDs,
 * attack path IDs, and annotation IDs.
 */
export function buildEvidenceRefsFromSelection(
  session: ScanSession,
  analysis: AttackPathAnalysisResult,
  annotations: AnalystAnnotation[],
  selection: {
    hostIps?: string[];
    serviceIds?: string[];
    attackPathIds?: string[];
    annotationIds?: string[];
  }
): EvidenceReference[] {
  const rawRefs: EvidenceReference[] = [];

  for (const hostIp of selection.hostIps ?? []) {
    rawRefs.push({
      id: `ref-host-${hostIp}`,
      type: 'nmap-host',
      sourceLabel: 'Nmap XML · Host',
      hostIp,
      summary: '',
    });

    const host = session.hosts.find((h) => h.ip === hostIp);
    if (host?.osGuess) {
      rawRefs.push({
        id: `ref-os-${hostIp}`,
        type: 'nmap-os',
        sourceLabel: 'Nmap XML · OS Fingerprint',
        hostIp,
        summary: '',
      });
    }
  }

  for (const serviceId of selection.serviceIds ?? []) {
    rawRefs.push({
      id: `ref-svc-${serviceId}`,
      type: 'nmap-service',
      sourceLabel: 'Nmap XML · Service',
      serviceId,
      summary: '',
    });
  }

  for (const attackPathId of selection.attackPathIds ?? []) {
    rawRefs.push({
      id: `ref-path-${attackPathId}`,
      type: 'attack-path',
      sourceLabel: 'Phase 3 · Attack-Surface Candidate',
      attackPathId,
      summary: '',
    });
  }

  for (const annotationId of selection.annotationIds ?? []) {
    rawRefs.push({
      id: `ref-note-${annotationId}`,
      type: 'analyst-annotation',
      sourceLabel: 'Analyst Note (Local)',
      annotationId,
      summary: '',
    });
  }

  return resolveEvidenceReferences(session, analysis, annotations, rawRefs);
}
