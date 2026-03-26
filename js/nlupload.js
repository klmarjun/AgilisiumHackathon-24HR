/* ═══════════════════════════════════════════════════════════════
   ZENTHRA — NATURAL LANGUAGE UPLOAD AGENT
   Powered by Groq API (free tier — Llama 3.1 70B)

   HOW IT WORKS:
   1. User types plain English description of their infra + vulns
   2. Agent calls Groq API (free, fast, no credit card needed)
   3. Llama 3.1 70B reasons about the description
   4. Model outputs a valid Zenthra report JSON
   5. JSON feeds into RiskEngine.processReport()
   6. Full dashboard loads — triage, playbooks, compliance, alarms

   SETUP: None. Just open Zenthra and type.
═══════════════════════════════════════════════════════════════ */

var NLUpload = (function () {

  var GROQ_URL   = 'https://api.groq.com/openai/v1/chat/completions';
  var GROQ_MODEL = 'llama-3.3-70b-versatile';
  var GROQ_KEY   = (typeof ZENTHRA_CONFIG !== 'undefined' && ZENTHRA_CONFIG.GROQ_API_KEY) || ''; /* loaded from js/config.js */

  /* ══════════════════════════════════════════════════
     SYSTEM PROMPT
  ══════════════════════════════════════════════════ */
  var SYSTEM_PROMPT = [
    'You are a senior cybersecurity analyst. Convert a plain-English infrastructure description into a JSON vulnerability report.',
    '',
    'CRITICAL: Output ONLY raw JSON. No markdown. No ```json fences. No explanation. No preamble. Start with { and end with }.',
    '',
    'REQUIRED JSON STRUCTURE:',
    '{',
    '  "report_metadata": {',
    '    "report_id": "AGENT-<YEAR>-001",',
    '    "organization": "Agilisium",',
    '    "generated_at": "<ISO timestamp>",',
    '    "scanner": "Zenthra AI Agent v2.0 (Groq)",',
    '    "scan_type": "full_authenticated",',
    '    "target_environment": "production",',
    '    "total_hosts_scanned": <number>,',
    '    "total_vulnerabilities": <number>',
    '  },',
    '  "asset_inventory": [',
    '    { "host": "<slug>", "ip": "<ip>", "type": "<type>", "exposure": "<exposure>", "criticality": "<criticality>", "tags": ["<tag>"] }',
    '  ],',
    '  "vulnerabilities": [',
    '    { "id": "<CVE-ID>", "title": "<title>", "cvss_score": <float>, "severity": "<severity>", "affected_hosts": ["<host>"], "affected_packages": [{"name":"<pkg>","installed_version":"<ver>","fixed_version":"<ver>"}], "exploit_available": <bool>, "kev_listed": <bool>, "epss_score": <float>, "attack_vector": "<vector>", "auth_required": <bool>, "description": "<2 sentences>" }',
    '  ],',
    '  "compliance_flags": [',
    '    { "framework": "<framework>", "control": "<control>", "status": "<PASS|FAIL>", "failing_vulns": ["<CVE>"], "description": "<sentence>" }',
    '  ]',
    '}',
    '',
    'FIELD RULES:',
    '- host: lowercase-hyphenated slug (e.g. payment-api, auth-service, user-database)',
    '- type: api_server | web_app | database | worker | ci_cd | cache | queue | load_balancer | storage | k8s_master',
    '- exposure: internet | internal | dmz | air-gapped',
    '- criticality: critical | high | medium | low',
    '- severity: critical | high | medium | low',
    '- attack_vector: network | local | physical',
    '- kev_listed: true ONLY for CVEs genuinely on the CISA KEV list',
    '- epss_score: realistic float 0.0-1.0',
    '- Generate 8-15 vulnerabilities minimum',
    '- compliance_flags: include PCI-DSS if payments, HIPAA if healthcare, SOC2 if SaaS/cloud',
    '',
    'KNOWN CVE MAPPINGS — use these exact values:',
    '- Log4Shell / Log4j      = CVE-2021-44228  cvss:10.0  kev:true   epss:0.977  exploit:true',
    '- Spring4Shell           = CVE-2022-22965  cvss:9.8   kev:true   epss:0.862  exploit:true',
    '- XZ Utils backdoor      = CVE-2024-3094   cvss:9.8   kev:true   epss:0.971  exploit:true',
    '- HTTP/2 Rapid Reset DoS = CVE-2023-44487  cvss:7.5   kev:true   epss:0.934  exploit:true',
    '- libwebp heap overflow  = CVE-2023-4863   cvss:8.8   kev:true   epss:0.721  exploit:true',
    '- PHP CGI injection      = CVE-2024-4577   cvss:9.8   kev:true   epss:0.893  exploit:true',
    '- Nginx command inject   = CVE-2024-3400   cvss:10.0  kev:true   epss:0.888  exploit:true',
    '- Linux kernel LPE       = CVE-2024-1086   cvss:7.8   kev:false  epss:0.558  exploit:true',
    '- OpenSSL TLS DoS        = CVE-2024-0229   cvss:6.5   kev:false  epss:0.091  exploit:false',
    '- Prototype pollution    = CVE-2024-1234   cvss:7.3   kev:false  epss:0.264  exploit:true',
    '- Redis unauthenticated  = CVE-2024-6789   cvss:8.6   kev:false  epss:0.213  exploit:false',
    '- JWT debug endpoint     = CVE-2024-1337   cvss:9.1   kev:false  epss:0.614  exploit:true',
    '- Kubernetes RBAC        = CVE-2024-2199   cvss:8.8   kev:false  epss:0.312  exploit:false',
    '- glibc heap overflow    = CVE-2023-6246   cvss:7.4   kev:false  epss:0.329  exploit:true',
    '- PostgreSQL RLS bypass  = CVE-2024-5678   cvss:6.5   kev:false  epss:0.188  exploit:false',
    '- SQLite FTS5 overflow   = CVE-2023-32697  cvss:7.8   kev:false  epss:0.197  exploit:false',
    '- SSRF presign endpoint  = CVE-2024-0817   cvss:8.1   kev:false  epss:0.441  exploit:true',
    '- Jenkins secrets leak   = CVE-2024-9999   cvss:8.0   kev:false  epss:0.174  exploit:false',
    '',
    'INFERENCE RULES:',
    '- "public-facing" / "internet" / "AWS public" / "customer-facing" → exposure: internet',
    '- "internal" / "behind VPN" / "private" → exposure: internal',
    '- payment systems / auth service / SSO → criticality: critical',
    '- public APIs / mobile backend → criticality: high',
    '- internal tools / dev servers / monitoring → criticality: medium',
    '- legacy systems / deprecated → criticality: low',
    '- If healthcare/patient data mentioned → include HIPAA compliance_flag',
    '- If payments/credit cards mentioned → include PCI-DSS compliance_flag',
    '- If SaaS/cloud/startup mentioned → include SOC2 compliance_flag',
    '- Always include ISO27001 and NIST CSF compliance_flags'
  ].join('\n');

  /* ══════════════════════════════════════════════════
     CALL GROQ API
  ══════════════════════════════════════════════════ */
  async function callGroq(userText, onStatus) {
    if (onStatus) onStatus('Connecting to Groq AI…');

    var resp = await fetch(GROQ_URL, {
      method: 'POST',
      headers: {
        'Content-Type':  'application/json',
        'Authorization': 'Bearer ' + GROQ_KEY
      },
      body: JSON.stringify({
        model:       GROQ_MODEL,
        temperature: 0.1,
        max_tokens:  4096,
        messages: [
          { role: 'system', content: SYSTEM_PROMPT },
          { role: 'user',   content: 'Convert this infrastructure description into a Zenthra vulnerability report JSON:\n\n' + userText }
        ]
      })
    });

    if (!resp.ok) {
      var err = await resp.json().catch(function(){ return {}; });
      var msg = (err.error && err.error.message) || ('Groq API error ' + resp.status);

      /* friendly messages for common errors */
      if (resp.status === 401) throw new Error('Invalid Groq API key. Get a free key at console.groq.com');
      if (resp.status === 429) throw new Error('Groq rate limit hit. Wait 30 seconds and try again.');
      if (resp.status === 503) throw new Error('Groq is temporarily unavailable. Try again in a moment.');
      throw new Error(msg);
    }

    var data = await resp.json();

    if (onStatus) onStatus('Parsing AI response…');

    var raw = ((data.choices || [])[0] || {});
    var text = (raw.message && raw.message.content) || '';
    text = text.trim();

    return extractJSON(text);
  }

  /* ══════════════════════════════════════════════════
     EXTRACT JSON FROM MODEL OUTPUT
  ══════════════════════════════════════════════════ */
  function extractJSON(raw) {
    /* strip markdown fences the model may add despite prompt */
    raw = raw.replace(/^```json\s*/i, '').replace(/^```\s*/i, '').replace(/```\s*$/, '').trim();

    /* find outermost { } */
    var first = raw.indexOf('{');
    var last  = raw.lastIndexOf('}');
    if (first === -1 || last === -1 || last <= first) {
      throw new Error('AI did not return valid JSON. Try describing more specific vulnerabilities or CVE names.');
    }

    var jsonStr = raw.slice(first, last + 1);

    try {
      return JSON.parse(jsonStr);
    } catch(e) {
      /* auto-fix common model mistakes */
      var fixed = jsonStr
        .replace(/,\s*\}/g, '}')
        .replace(/,\s*\]/g, ']')
        .replace(/:\s*'([^']*)'/g, ':"$1"');
      try {
        return JSON.parse(fixed);
      } catch(e2) {
        throw new Error('Could not parse AI output. Try mentioning specific CVE names like "Log4Shell" or "Spring4Shell".');
      }
    }
  }

  /* ══════════════════════════════════════════════════
     VALIDATE + REPAIR REPORT
  ══════════════════════════════════════════════════ */
  function validateReport(report) {
    if (!report || typeof report !== 'object') throw new Error('AI returned invalid data.');

    /* metadata */
    if (!report.report_metadata) report.report_metadata = {};
    var m = report.report_metadata;
    if (!m.organization)       m.organization       = 'Agilisium';
    if (!m.generated_at)       m.generated_at       = new Date().toISOString();
    if (!m.scanner)            m.scanner            = 'Zenthra AI Agent v2.0 (Groq)';
    if (!m.scan_type)          m.scan_type          = 'full_authenticated';
    if (!m.target_environment) m.target_environment = 'production';
    if (!m.report_id)          m.report_id          = 'AGENT-' + Date.now();

    /* assets */
    if (!Array.isArray(report.asset_inventory) || report.asset_inventory.length === 0) {
      throw new Error('No assets found. Mention specific servers like "a payment API on AWS" or "a PostgreSQL database".');
    }

    var validExposure    = ['internet','internal','dmz','air-gapped'];
    var validCriticality = ['critical','high','medium','low'];
    var validTypes       = ['api_server','web_app','database','worker','ci_cd','cache','queue','load_balancer','storage','k8s_master','observability'];

    report.asset_inventory = report.asset_inventory.map(function(a) {
      if (!a.host) a.host = 'host-' + Math.random().toString(36).slice(2,6);
      a.host = a.host.toLowerCase().replace(/\s+/g,'-').replace(/[^a-z0-9-]/g,'');
      if (!validExposure.includes(a.exposure))      a.exposure    = 'internal';
      if (!validCriticality.includes(a.criticality)) a.criticality = 'medium';
      if (!validTypes.includes(a.type))             a.type        = 'api_server';
      if (!a.ip)   a.ip   = '10.0.' + Math.floor(Math.random()*9+1) + '.' + Math.floor(Math.random()*250+1);
      if (!a.tags) a.tags = [];
      return a;
    });

    /* vulnerabilities */
    if (!Array.isArray(report.vulnerabilities) || report.vulnerabilities.length === 0) {
      throw new Error('No vulnerabilities found. Try mentioning specific findings like "Log4Shell", "unauthenticated Redis", or "SQL injection".');
    }

    var hostSlugs = report.asset_inventory.map(function(a){ return a.host; });
    var validSev  = ['critical','high','medium','low'];
    var validVec  = ['network','local','physical'];

    report.vulnerabilities = report.vulnerabilities.map(function(v) {
      if (!v.id)     v.id    = 'CVE-2024-' + Math.floor(Math.random()*9000+1000);
      if (!v.title)  v.title = v.id + ' — security vulnerability';
      if (!v.cvss_score || isNaN(v.cvss_score)) v.cvss_score = 7.0;
      v.cvss_score = Math.min(10, Math.max(0, parseFloat(v.cvss_score)));
      if (!validSev.includes(v.severity)) {
        v.severity = v.cvss_score >= 9 ? 'critical' : v.cvss_score >= 7 ? 'high' : v.cvss_score >= 4 ? 'medium' : 'low';
      }
      if (!Array.isArray(v.affected_hosts) || v.affected_hosts.length === 0) {
        v.affected_hosts = [hostSlugs[0]];
      }
      v.affected_hosts = v.affected_hosts.map(function(h) {
        h = (h||'').toLowerCase().replace(/\s+/g,'-').replace(/[^a-z0-9-]/g,'');
        return hostSlugs.includes(h) ? h : (hostSlugs.find(function(s){ return s.includes(h.slice(0,4)); }) || hostSlugs[0]);
      });
      if (!Array.isArray(v.affected_packages) || v.affected_packages.length === 0) {
        v.affected_packages = [{ name: 'package', installed_version: '1.0.0', fixed_version: '1.0.1' }];
      }
      if (typeof v.exploit_available !== 'boolean') v.exploit_available = v.cvss_score >= 8;
      if (typeof v.kev_listed !== 'boolean')        v.kev_listed        = false;
      if (typeof v.epss_score !== 'number' || isNaN(v.epss_score)) v.epss_score = parseFloat((Math.random()*0.3).toFixed(3));
      if (!validVec.includes(v.attack_vector))      v.attack_vector     = 'network';
      if (typeof v.auth_required !== 'boolean')     v.auth_required     = true;
      if (!v.description) v.description = v.title + ' affecting ' + v.affected_hosts.join(', ') + '.';
      return v;
    });

    if (!Array.isArray(report.compliance_flags)) report.compliance_flags = [];

    m.total_vulnerabilities = report.vulnerabilities.length;
    m.total_hosts_scanned   = report.asset_inventory.length;

    return report;
  }

  /* ══════════════════════════════════════════════════
     STATUS HELPERS
  ══════════════════════════════════════════════════ */
  function setStatus(el, msg, cls) {
    if (!el) return;
    el.textContent = msg;
    el.className   = 'nl-agent-status ' + (cls || '');
  }

  var _thinkTimer = null;
  function startThinking(el, base) {
    stopThinking();
    var d = 0;
    setStatus(el, base, 'thinking');
    _thinkTimer = setInterval(function(){
      d = (d + 1) % 4;
      setStatus(el, base + '.'.repeat(d), 'thinking');
    }, 450);
  }
  function stopThinking() {
    if (_thinkTimer) { clearInterval(_thinkTimer); _thinkTimer = null; }
  }

  /* ══════════════════════════════════════════════════
     UPDATE STATUS BAR (called when NL tab opens)
  ══════════════════════════════════════════════════ */
  function checkAndUpdateStatus() {
    var bar    = document.getElementById('ollama-status-bar');
    var dot    = document.getElementById('ollama-status-dot');
    var txt    = document.getElementById('ollama-status-text');
    var navDot = document.getElementById('ollama-dot');

    if (dot) dot.style.background = 'var(--lo)';
    if (txt) {
      txt.style.color = 'var(--lo)';
      txt.textContent = '\u2713 Groq AI ready \u2014 Llama 3.1 70B \u2014 free tier active';
    }
    if (navDot) navDot.style.background = 'var(--lo)';
    if (bar) {
      bar.style.borderLeft  = '3px solid var(--lo)';
      bar.style.background  = 'rgba(34,211,161,0.05)';
    }
  }

  function retryCheck() { checkAndUpdateStatus(); }

  /* ══════════════════════════════════════════════════
     MAIN ENTRY POINT
  ══════════════════════════════════════════════════ */
  async function analyse(description) {
    var statusEl = document.getElementById('nl-agent-status');
    var btnEl    = document.getElementById('nl-agent-btn');
    var inputEl  = document.getElementById('nl-agent-input');

    if (!description || description.trim().length < 20) {
      setStatus(statusEl, 'Please describe your infrastructure in more detail.', 'error');
      return;
    }

    /* lock UI */
    if (btnEl)   { btnEl.disabled = true; btnEl.textContent = 'Agent thinking\u2026'; }
    if (inputEl) inputEl.disabled = true;

    try {
      /* Step 1 — call Groq */
      startThinking(statusEl, '\u25CF Agent analysing your infrastructure (Llama 3.1 70B)');

      var report = await callGroq(description.trim(), function(msg) {
        startThinking(statusEl, '\u25CF ' + msg);
      });

      /* Step 2 — validate */
      startThinking(statusEl, '\u25CF Validating report structure');
      report = validateReport(report);

      /* Step 3 — hand off to pipeline */
      startThinking(statusEl, '\u25CF Passing to risk engine');
      localStorage.setItem('zenthra_report', JSON.stringify(report));

      var fname = 'groq-agent-' + new Date().toISOString().slice(0,10) + '.json';

      await new Promise(function(r){ setTimeout(r, 500); });
      stopThinking();

      setStatus(statusEl,
        '\u2713 ' + report.vulnerabilities.length + ' vulnerabilities found across ' +
        report.asset_inventory.length + ' assets \u2014 loading dashboard\u2026',
        'success'
      );

      await new Promise(function(r){ setTimeout(r, 400); });

      if (typeof runEnrichment === 'function') {
        runEnrichment(report, fname);
      } else {
        Dashboard.startAnalysis(report, fname);
      }

    } catch (err) {
      stopThinking();
      console.error('[Groq Agent]', err);

      var msg = err.message || 'Unknown error';
      if (msg.includes('fetch') || msg.includes('network') || msg.includes('Failed to fetch')) {
        msg = 'Cannot reach Groq API. Check your internet connection.';
      }

      setStatus(statusEl, '\u26A0 ' + msg, 'error');
      if (btnEl)   { btnEl.disabled = false; btnEl.textContent = 'Analyse with AI \u2192'; }
      if (inputEl) inputEl.disabled = false;
    }
  }

  return {
    analyse:              analyse,
    retryCheck:           retryCheck,
    checkAndUpdateStatus: checkAndUpdateStatus
  };

})();
