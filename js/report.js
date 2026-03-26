/* ZENTHRA PDF/HTML REPORT GENERATOR */
var ZenReport = (function () {

  function sevColor(s) { return s==='critical'?'#ff3f3f':s==='high'?'#ff8c00':s==='medium'?'#f5c518':'#22d3a1'; }

  function riskColor(r) { return r>=85?'#ff3f3f':r>=65?'#ff8c00':r>=45?'#f5c518':'#22d3a1'; }

  function aiInsight(v, org) {
    var hosts = (v.affected_hosts||[]).join(', ');
    var plain = [];
    // Business impact in plain English
    if (v.kev_listed) plain.push('Attackers are <strong>actively using this vulnerability in real attacks right now</strong> — this is not theoretical.');
    if (!v.auth_required && v.attack_vector==='network') plain.push('Anyone on the internet can exploit this <strong>without any password or account</strong>.');
    if ((v.affected_hosts||[]).some(function(h){return h.match(/payment|finance|billing|transaction/i);})) plain.push('This affects your <strong>payment systems</strong> — a breach could mean financial loss and regulatory fines (PCI-DSS).');
    if ((v.affected_hosts||[]).some(function(h){return h.match(/auth|login|identity|jwt/i);})) plain.push('This affects <strong>user authentication</strong> — attackers could log in as any user including admins.');
    if ((v.affected_hosts||[]).some(function(h){return h.match(/database|postgres|mysql|redis/i);})) plain.push('Your <strong>database is at risk</strong> — customer data could be stolen or destroyed.');
    if (v.risk >= 85 && plain.length === 0) plain.push('This vulnerability has a very high business risk score (' + v.risk + '/100) because of the combination of its severity, exploit availability, and the critical nature of the affected system.');
    if (plain.length === 0) plain.push('This vulnerability affects ' + hosts + ' and should be remediated within the stated SLA to prevent potential exploitation.');
    return plain.join(' ');
  }

  function buildHTML(vulns, meta, isFiltered, filterLabel) {
    var org       = meta && meta.organization || 'Your Organisation';
    var date      = new Date().toLocaleDateString('en-GB', {year:'numeric',month:'long',day:'numeric'});
    var crit      = vulns.filter(function(v){return v.severity==='critical';}).length;
    var high      = vulns.filter(function(v){return v.severity==='high';}).length;
    var med       = vulns.filter(function(v){return v.severity==='medium';}).length;
    var kev       = vulns.filter(function(v){return v.kev_listed;}).length;
    var exp       = vulns.filter(function(v){return v.exploit_available||v.kev_listed;}).length;
    var avgRisk   = vulns.length ? Math.round(vulns.reduce(function(a,v){return a+v.risk;},0)/vulns.length) : 0;
    var urgent    = vulns.filter(function(v){return v.slaClass==='sla-24';}).length;

    // Executive AI summary
    var execSummary = org + ' has ' + vulns.length + ' vulnerabilit' + (vulns.length===1?'y':'ies') +
      (isFiltered ? ' matching the filter "' + filterLabel + '"' : ' in the current scan') + '. ' +
      (kev > 0 ? kev + ' of these are being actively exploited by attackers right now (CISA KEV list) — this means real criminals are using these vulnerabilities in attacks today, not just theoretically. ' : '') +
      (urgent > 0 ? urgent + ' vulnerabilit' + (urgent===1?'y needs':'ies need') + ' to be fixed within 24 hours. ' : '') +
      'The average business risk score is ' + avgRisk + ' out of 100. ' +
      (crit > 0 ? 'The ' + crit + ' critical vulnerabilit' + (crit===1?'y':'ies') + ' should be treated as a security emergency and addressed immediately.' : 'No critical vulnerabilities found — continue monitoring.');

    var rows = vulns.map(function(v, i) {
      var pkg = v.affected_packages && v.affected_packages[0];
      var insight = aiInsight(v, org);
      return '<tr style="background:' + (i%2===0?'#1a1e2e':'#1e2338') + '">' +
        '<td style="padding:10px 12px;border-bottom:1px solid #2a2e40;font-weight:600;color:#dde4f0;font-size:12px">' + v.id + '</td>' +
        '<td style="padding:10px 12px;border-bottom:1px solid #2a2e40;font-size:11px;color:#b0b8d0;max-width:220px">' + v.title + '</td>' +
        '<td style="padding:10px 12px;border-bottom:1px solid #2a2e40;text-align:center"><span style="background:' + sevColor(v.severity) + '22;color:' + sevColor(v.severity) + ';padding:3px 8px;border-radius:4px;font-size:10px;font-weight:700">' + v.severity.toUpperCase() + '</span></td>' +
        '<td style="padding:10px 12px;border-bottom:1px solid #2a2e40;text-align:center;font-weight:800;color:' + riskColor(v.risk) + ';font-size:14px">' + v.risk + '</td>' +
        '<td style="padding:10px 12px;border-bottom:1px solid #2a2e40;font-size:11px;color:#b0b8d0">' + (v.affected_hosts||[]).join(', ') + '</td>' +
        '<td style="padding:10px 12px;border-bottom:1px solid #2a2e40;text-align:center">' + (v.kev_listed?'<span style="color:#ff3f3f;font-weight:700">⚡ YES</span>':'<span style="color:#22d3a1">No</span>') + '</td>' +
        '<td style="padding:10px 12px;border-bottom:1px solid #2a2e40;font-size:11px;color:' + sevColor(v.severity) + ';font-weight:600">' + v.sla + '</td>' +
        '<td style="padding:10px 12px;border-bottom:1px solid #2a2e40;font-size:11px;color:#8be9fd">' + (pkg ? pkg.name + ' ' + pkg.installed_version + ' → ' + pkg.fixed_version : 'See advisory') + '</td>' +
        '</tr>' +
        '<tr style="background:' + (i%2===0?'#161a28':'#1a1e2e') + '">' +
        '<td colspan="8" style="padding:8px 12px 14px 12px;border-bottom:2px solid #2a2e40">' +
          '<div style="font-size:11px;color:#6272a4;margin-bottom:4px;font-weight:600;text-transform:uppercase;letter-spacing:.05em">🤖 AI Business Impact Analysis</div>' +
          '<div style="font-size:12px;color:#c0c8e0;line-height:1.65">' + insight + '</div>' +
        '</td>' +
        '</tr>';
    }).join('');

    return '<!DOCTYPE html><html><head><meta charset="UTF-8"/>' +
      '<title>Zenthra Security Report — ' + org + '</title>' +
      '<style>' +
        'body{margin:0;font-family:"IBM Plex Mono",monospace;background:#0a0c10;color:#dde4f0}' +
        '@import url("https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=Syne:wght@700;800&display=swap");' +
        'h1,h2,h3{font-family:"Syne",sans-serif}' +
        '@media print{body{background:#fff;color:#000}.no-print{display:none}' +
          'tr{break-inside:avoid}' +
        '}' +
      '</style>' +
      '</head><body>' +

      // Header
      '<div style="background:linear-gradient(135deg,#0e1320,#141b2d);padding:40px 48px;border-bottom:3px solid #00d4ff">' +
        '<div style="display:flex;justify-content:space-between;align-items:flex-start">' +
          '<div>' +
            '<div style="display:flex;align-items:center;gap:12px;margin-bottom:16px">' +
              '<svg width="36" height="36" viewBox="0 0 48 48" fill="none" style="color:#00d4ff"><circle cx="24" cy="24" r="21" stroke="currentColor" stroke-width="1.5" stroke-dasharray="4 2" opacity=".4"/><circle cx="24" cy="24" r="15" stroke="currentColor" stroke-width="1.5" opacity=".7"/><polygon points="24,17 30,24 24,31 18,24" fill="currentColor" opacity=".9"/></svg>' +
              '<div style="font-family:Syne,sans-serif;font-size:26px;font-weight:800;color:#dde4f0">Zenthra<span style="color:#00d4ff"> Security Report</span></div>' +
            '</div>' +
            '<div style="font-size:20px;font-weight:700;color:#dde4f0;margin-bottom:6px">' + org + '</div>' +
            '<div style="font-size:13px;color:#5a6a8a">Generated: ' + date + (isFiltered ? ' · Filtered: ' + filterLabel : ' · Full Report') + '</div>' +
          '</div>' +
          '<div style="text-align:right;background:rgba(255,63,63,.1);border:1px solid rgba(255,63,63,.3);border-radius:10px;padding:16px 22px">' +
            '<div style="font-size:11px;color:#5a6a8a;text-transform:uppercase;letter-spacing:.07em;margin-bottom:4px">Overall Status</div>' +
            '<div style="font-size:28px;font-weight:800;color:' + (crit>0?'#ff3f3f':high>0?'#ff8c00':'#22d3a1') + '">' + (crit>0?'CRITICAL':high>0?'HIGH RISK':'MODERATE') + '</div>' +
            '<div style="font-size:12px;color:#5a6a8a;margin-top:4px">' + vulns.length + ' vulnerabilities found</div>' +
          '</div>' +
        '</div>' +
      '</div>' +

      // Stat cards
      '<div style="display:grid;grid-template-columns:repeat(6,1fr);gap:0;background:#0e1320;border-bottom:1px solid #1a2238">' +
        [
          {l:'Critical',v:crit,c:'#ff3f3f'},
          {l:'High',v:high,c:'#ff8c00'},
          {l:'Medium',v:med,c:'#f5c518'},
          {l:'KEV Listed',v:kev,c:'#ff3f3f'},
          {l:'With Exploits',v:exp,c:'#ff8c00'},
          {l:'Avg Risk Score',v:avgRisk+'/100',c:'#00d4ff'}
        ].map(function(s){
          return '<div style="padding:20px 24px;border-right:1px solid #1a2238;position:relative;overflow:hidden">'+
            '<div style="position:absolute;top:0;left:0;right:0;height:3px;background:'+s.c+'"></div>'+
            '<div style="font-size:10px;color:#5a6a8a;text-transform:uppercase;letter-spacing:.07em;margin-bottom:6px">'+s.l+'</div>'+
            '<div style="font-size:28px;font-weight:800;color:'+s.c+';font-family:Syne,sans-serif">'+s.v+'</div>'+
          '</div>';
        }).join('') +
      '</div>' +

      // Executive Summary
      '<div style="padding:32px 48px;background:#0e1320;border-bottom:2px solid #1a2238">' +
        '<div style="font-size:13px;color:#7c3aed;text-transform:uppercase;letter-spacing:.08em;font-weight:700;margin-bottom:12px">Executive Summary</div>' +
        '<div style="background:linear-gradient(135deg,rgba(124,58,237,.08),rgba(0,212,255,.06));border:1px solid rgba(124,58,237,.25);border-radius:10px;padding:20px 24px">' +
          '<div style="font-size:13px;color:#dde4f0;line-height:1.8">' + execSummary + '</div>' +
        '</div>' +
      '</div>' +

      // Vulnerabilities table
      '<div style="padding:32px 48px">' +
        '<div style="font-size:13px;color:#7c3aed;text-transform:uppercase;letter-spacing:.08em;font-weight:700;margin-bottom:16px">Vulnerability Details' + (isFiltered?' — '+filterLabel:'') + ' ('+vulns.length+')</div>' +
        '<table style="width:100%;border-collapse:collapse;font-size:12px">' +
          '<thead><tr style="background:#141b2d">' +
            '<th style="padding:10px 12px;text-align:left;color:#5a6a8a;font-size:10px;text-transform:uppercase;letter-spacing:.07em;font-weight:600">CVE ID</th>' +
            '<th style="padding:10px 12px;text-align:left;color:#5a6a8a;font-size:10px;text-transform:uppercase;letter-spacing:.07em;font-weight:600">Vulnerability</th>' +
            '<th style="padding:10px 12px;text-align:center;color:#5a6a8a;font-size:10px;text-transform:uppercase;letter-spacing:.07em;font-weight:600">Severity</th>' +
            '<th style="padding:10px 12px;text-align:center;color:#5a6a8a;font-size:10px;text-transform:uppercase;letter-spacing:.07em;font-weight:600">Risk</th>' +
            '<th style="padding:10px 12px;text-align:left;color:#5a6a8a;font-size:10px;text-transform:uppercase;letter-spacing:.07em;font-weight:600">Affected Host</th>' +
            '<th style="padding:10px 12px;text-align:center;color:#5a6a8a;font-size:10px;text-transform:uppercase;letter-spacing:.07em;font-weight:600">KEV</th>' +
            '<th style="padding:10px 12px;text-align:left;color:#5a6a8a;font-size:10px;text-transform:uppercase;letter-spacing:.07em;font-weight:600">SLA</th>' +
            '<th style="padding:10px 12px;text-align:left;color:#5a6a8a;font-size:10px;text-transform:uppercase;letter-spacing:.07em;font-weight:600">Fix</th>' +
          '</thead><tbody>' + rows + '</tbody></table>' +
      '</div>' +

      // Footer
      '<div style="padding:24px 48px;background:#0e1320;border-top:1px solid #1a2238;display:flex;justify-content:space-between;align-items:center">' +
        '<div style="font-size:11px;color:#5a6a8a">Generated by <strong style="color:#00d4ff">Zenthra</strong> Vulnerability Intelligence · ' + date + '</div>' +
        '<div style="font-size:11px;color:#5a6a8a">Confidential — Security Use Only</div>' +
      '</div>' +

      '<div class="no-print" style="position:fixed;bottom:20px;left:50%;transform:translateX(-50%);display:flex;gap:10px">' +
        '<button onclick="window.print()" style="font-family:IBM Plex Mono,monospace;font-size:12px;padding:10px 24px;border-radius:8px;background:#00d4ff;color:#000;border:none;cursor:pointer;font-weight:600">🖨 Print / Save as PDF</button>' +
        '<button onclick="window.close()" style="font-family:IBM Plex Mono,monospace;font-size:12px;padding:10px 24px;border-radius:8px;background:transparent;color:#5a6a8a;border:1px solid #2a2e40;cursor:pointer">Close</button>' +
      '</div>' +

      '</body></html>';
  }

  function generate(vulns, meta, filterLabel) {
    var isFiltered = !!(filterLabel && filterLabel !== 'all' && filterLabel !== '');
    var html = buildHTML(vulns, meta, isFiltered, filterLabel || 'All Vulnerabilities');
    var blob = new Blob([html], {type:'text/html;charset=utf-8'});
    var url  = URL.createObjectURL(blob);
    var win  = window.open(url, '_blank');
    if (!win) alert('Please allow popups to view the report. Then use Print → Save as PDF.');
  }

  return { generate: generate };
})();
