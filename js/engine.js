/* ═══════════════════════════════════
   ZENTHRA — RISK ENGINE
   Parses report JSON, computes
   contextual business risk scores
═══════════════════════════════════ */

const RiskEngine = (() => {

  function assetInfo(report, host) {
    const inv = report.asset_inventory || [];
    return inv.find(a => a.host === host) || { exposure: 'internal', criticality: 'medium' };
  }

  function calcRisk(vuln, report) {
    let score = vuln.cvss_score * 7;

    // Exploit intelligence boost
    if (vuln.kev_listed)                    score += 25;
    if (vuln.exploit_available && !vuln.kev_listed) score += 12;
    if ((vuln.epss_score || 0) > 0.8)       score += 10;
    else if ((vuln.epss_score || 0) > 0.5)  score += 5;

    // Auth-not-required is higher risk
    if (!vuln.auth_required) score += 8;

    // Asset context
    const hosts = (vuln.affected_hosts || []).map(h => assetInfo(report, h));
    const hasInternet  = hosts.some(a => a.exposure === 'internet');
    const hasCritical  = hosts.some(a => a.criticality === 'critical');
    const hasHighAsset = hosts.some(a => a.criticality === 'high');
    if (hasInternet)  score += 15;
    if (hasCritical)  score += 12;
    if (hasHighAsset) score += 5;

    return Math.min(100, Math.round(score));
  }

  function getSLA(risk, severity) {
    if (severity === 'critical' || risk >= 85) return { label: '4–24h',  cls: 'sla-24' };
    if (severity === 'high'     || risk >= 65) return { label: '3 days', cls: 'sla-3d' };
    if (risk >= 40)                            return { label: '7 days', cls: 'sla-7d' };
    return { label: 'Monitor', cls: 'sla-mon' };
  }

  function generateAIReason(vuln, risk, report) {
    const hosts = (vuln.affected_hosts || []).join(', ') || 'unknown asset';
    const exploitStatus = vuln.kev_listed
      ? 'actively exploited in the wild (CISA KEV-listed)'
      : vuln.exploit_available
        ? 'public proof-of-concept exploit available'
        : 'no known public exploit';
    const authStatus = vuln.auth_required ? 'requires authentication' : 'requires NO authentication';
    const exposure = (vuln.affected_hosts || []).some(h => assetInfo(report, h).exposure === 'internet')
      ? 'internet-facing asset — directly reachable by external attackers'
      : 'internal asset — requires network access to exploit';
    const delta = risk - Math.round(vuln.cvss_score * 10);
    const deltaNote = delta > 5
      ? `Business risk score is ${delta} points higher than the raw CVSS-based score due to context: `
      : 'Contextual factors: ';

    return `${vuln.title} affects <strong>${hosts}</strong>. ` +
      `CVSS is ${vuln.cvss_score} (raw) → Business Risk rescored to <strong>${risk}/100</strong>. ` +
      `${deltaNote}${exploitStatus}, ${authStatus}, ${exposure}. ` +
      `EPSS exploitation probability: ${vuln.epss_score != null ? ((vuln.epss_score) * 100).toFixed(1) + '%' : 'N/A'}.`;
  }

  function generateFixSteps(vuln) {
    const pkg = (vuln.affected_packages || [])[0];
    const steps = [
      `Upgrade ${pkg ? pkg.name : 'affected package'} to ${pkg ? pkg.fixed_version || 'latest patched version' : 'latest patched version'}`,
      `Audit all instances of ${(vuln.affected_hosts || []).join(', ')} for signs of prior exploitation`,
      `Review access and application logs for anomalous activity in the past 72 hours`,
    ];
    if (!vuln.auth_required) steps.push('Deploy WAF rule or access control as an immediate interim mitigation');
    if (vuln.attack_vector === 'network') steps.push('Consider temporary network isolation of affected service until patch is applied');
    if (vuln.kev_listed) steps.push('This is a CISA KEV-listed CVE — escalate to incident response and notify security leadership');
    return steps;
  }

  function generateImmediateActions(vuln, risk) {
    const actions = [];
    if (vuln.kev_listed) {
      actions.push({ priority: 'IMMEDIATE', action: `Activate incident response — this CVE is actively exploited in the wild`, detail: 'Contact security lead and escalate now' });
    }
    if (!vuln.auth_required && (vuln.affected_hosts || []).length > 0) {
      actions.push({ priority: 'NOW', action: 'Block unauthenticated access via firewall/WAF rule', detail: `Affects: ${(vuln.affected_hosts || []).join(', ')}` });
    }
    if (risk >= 85) {
      actions.push({ priority: 'URGENT', action: 'Isolate affected host from production traffic', detail: 'Risk score indicates critical business exposure' });
    }
    actions.push({ priority: 'PATCH', action: `Apply vendor patch — ${(vuln.affected_packages || [{}])[0].name || 'package'} → ${(vuln.affected_packages || [{}])[0].fixed_version || 'latest'}`, detail: 'Verify patch in staging before production' });
    actions.push({ priority: 'VERIFY', action: 'Run re-scan after patching to confirm remediation', detail: 'Update ticket and notify team' });
    return actions;
  }

  function processReport(rawData) {
    const vulns = (rawData.vulnerabilities || []).map(v => {
      const risk = calcRisk(v, rawData);
      const sla  = getSLA(risk, v.severity);
      return {
        ...v,
        risk,
        sla: sla.label,
        slaClass: sla.cls,
        aiReason: generateAIReason(v, risk, rawData),
        fixSteps: generateFixSteps(v),
        immediateActions: generateImmediateActions(v, risk),
      };
    }).sort((a, b) => b.risk - a.risk);

    return { ...rawData, vulns };
  }

  return { processReport, calcRisk, getSLA };
})();
