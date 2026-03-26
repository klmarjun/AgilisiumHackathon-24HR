/* ═══════════════════════════════════
   ZENTHRA — DASHBOARD LOGIC
═══════════════════════════════════ */

const Dashboard = (() => {
  let REPORT  = null;
  let VULNS   = [];
  let selId   = null;
  let curFilter = 'all';
  let charts  = {};

  /* ── Toast ── */
  function toast(msg, type = 'success') {
    const container = document.getElementById('toast-container') || (() => {
      const el = document.createElement('div');
      el.className = 'toast-container'; el.id = 'toast-container';
      document.body.appendChild(el); return el;
    })();
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.innerHTML = `${type === 'success' ? '✓' : '⚠'} ${msg}`;
    container.appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  /* ── Load Demo ── */
  function loadDemo() {
    const DEMO = {"report_metadata":{"report_id":"SCAN-2024-0323-001","generated_at":"2024-03-23T08:42:11Z","scanner":"Zenthra Scanner v1.0","scan_type":"full_authenticated","target_environment":"production","total_hosts_scanned":34,"total_vulnerabilities":80,"organization":"Agilisium"},"asset_inventory":[{"host":"payments-api-prod","ip":"10.0.1.12","type":"api_server","exposure":"internet","criticality":"critical","tags":["payments","pci-dss","customer-data"]},{"host":"auth-service-prod","ip":"10.0.1.8","type":"api_server","exposure":"internal","criticality":"critical","tags":["auth","jwt","identity"]},{"host":"data-pipeline-prod","ip":"10.0.2.5","type":"worker","exposure":"internal","criticality":"high","tags":["etl","s3","log4j"]},{"host":"k8s-cluster-prod","ip":"10.0.0.1","type":"k8s_master","exposure":"internal","criticality":"critical","tags":["kubernetes","orchestration"]},{"host":"media-service-prod","ip":"10.0.1.21","type":"api_server","exposure":"internet","criticality":"high","tags":["uploads","images","cdn"]},{"host":"reporting-api-int","ip":"10.0.3.7","type":"api_server","exposure":"internal","criticality":"medium","tags":["reporting","pdf-export"]},{"host":"worker-nodes-prod","ip":"10.0.2.0/24","type":"k8s_worker","exposure":"internal","criticality":"high","tags":["kubernetes","workloads"]},{"host":"admin-panel-int","ip":"10.0.4.2","type":"web_app","exposure":"internal","criticality":"medium","tags":["admin","internal-only"]},{"host":"postgres-primary","ip":"10.0.5.3","type":"database","exposure":"internal","criticality":"critical","tags":["postgresql","primary-db"]},{"host":"redis-cache-prod","ip":"10.0.5.8","type":"cache","exposure":"internal","criticality":"medium","tags":["redis","session-store"]},{"host":"nginx-ingress","ip":"203.0.113.10","type":"load_balancer","exposure":"internet","criticality":"high","tags":["ingress","tls-termination"]},{"host":"ci-cd-runner","ip":"10.0.6.4","type":"ci_cd","exposure":"internal","criticality":"high","tags":["github-actions","build","secrets"]}],"vulnerabilities":[{"id":"CVE-2024-3094","title":"XZ Utils supply chain backdoor — unauthenticated RCE via SSH","cvss_score":9.8,"severity":"critical","affected_hosts":["payments-api-prod"],"affected_packages":[{"name":"xz-utils","installed_version":"5.6.1","fixed_version":"5.4.6"}],"exploit_available":true,"kev_listed":true,"epss_score":0.942,"attack_vector":"network","auth_required":false,"description":"XZ Utils 5.6.0-5.6.1 contain a malicious backdoor allowing unauthenticated RCE on systems with systemd-based SSH daemons. Payments API is public-facing and running the vulnerable version."},{"id":"CVE-2024-3400","title":"nginx ingress command injection — internet-facing RCE","cvss_score":10.0,"severity":"critical","affected_hosts":["nginx-ingress"],"affected_packages":[{"name":"nginx","installed_version":"1.24.0","fixed_version":"1.25.4"}],"exploit_available":true,"kev_listed":true,"epss_score":0.889,"attack_vector":"network","auth_required":false,"description":"Command injection in nginx config parsing. Unauthenticated RCE on the public ingress controller."},{"id":"CVE-2022-22965","title":"Spring4Shell — Spring Framework RCE via classLoader","cvss_score":9.8,"severity":"critical","affected_hosts":["payments-api-prod"],"affected_packages":[{"name":"spring-core","installed_version":"5.3.17","fixed_version":"5.3.18"}],"exploit_available":true,"kev_listed":true,"epss_score":0.863,"attack_vector":"network","auth_required":false,"description":"RCE in Spring Framework via classLoader manipulation. Payments API is a Spring Boot app exposed to the internet."},{"id":"CVE-2021-44228","title":"Log4Shell — JNDI injection RCE in Apache Log4j2","cvss_score":10.0,"severity":"critical","affected_hosts":["data-pipeline-prod"],"affected_packages":[{"name":"log4j-core","installed_version":"2.14.1","fixed_version":"2.17.1"}],"exploit_available":true,"kev_listed":true,"epss_score":0.976,"attack_vector":"network","auth_required":false,"description":"Apache Log4j2 JNDI lookup allows crafted messages to trigger outbound LDAP/RMI, leading to RCE. Data pipeline logs externally-sourced user data."},{"id":"CVE-2024-2199","title":"Kubernetes RBAC — cluster-admin privilege escalation","cvss_score":8.8,"severity":"critical","affected_hosts":["k8s-cluster-prod"],"affected_packages":[{"name":"kubernetes","installed_version":"1.27.2","fixed_version":"1.28.0"}],"exploit_available":false,"kev_listed":false,"epss_score":0.381,"attack_vector":"network","auth_required":true,"description":"Misconfigured RBAC allows default namespace service accounts to escalate to cluster-admin."},{"id":"CVE-2024-1337","title":"Auth service debug endpoint leaks JWT signing keys","cvss_score":9.1,"severity":"critical","affected_hosts":["auth-service-prod"],"affected_packages":[{"name":"auth-service","installed_version":"2.3.1","fixed_version":"2.3.4"}],"exploit_available":true,"kev_listed":false,"epss_score":0.614,"attack_vector":"network","auth_required":false,"description":"The /debug/tokens endpoint is enabled in production, exposing JWT signing key and all active session tokens in plaintext."},{"id":"CVE-2024-0817","title":"SSRF in reporting API PDF export endpoint","cvss_score":8.1,"severity":"high","affected_hosts":["reporting-api-int"],"affected_packages":[{"name":"reporting-service","installed_version":"1.4.2","fixed_version":"1.5.0"}],"exploit_available":true,"kev_listed":false,"epss_score":0.442,"attack_vector":"network","auth_required":true,"description":"Unvalidated URL in PDF export allows SSRF — attackers can reach cloud metadata endpoint to steal IAM credentials."},{"id":"CVE-2023-4863","title":"Heap buffer overflow in libwebp — image processing RCE","cvss_score":8.8,"severity":"high","affected_hosts":["media-service-prod"],"affected_packages":[{"name":"libwebp","installed_version":"1.2.4","fixed_version":"1.3.2"}],"exploit_available":true,"kev_listed":true,"epss_score":0.713,"attack_vector":"network","auth_required":false,"description":"Critical heap buffer overflow in libwebp. Media service accepts unauthenticated WebP uploads from the public internet."},{"id":"CVE-2024-1086","title":"Linux kernel use-after-free — local privilege escalation","cvss_score":7.8,"severity":"high","affected_hosts":["worker-nodes-prod"],"affected_packages":[{"name":"linux-image","installed_version":"6.1.0-17","fixed_version":"6.7.0"}],"exploit_available":true,"kev_listed":false,"epss_score":0.556,"attack_vector":"local","auth_required":true,"description":"Use-after-free in nf_tables subsystem. Local users or escaped containers can gain root."},{"id":"CVE-2024-9999","title":"Secrets exposed in CI/CD environment variables","cvss_score":8.0,"severity":"high","affected_hosts":["ci-cd-runner"],"affected_packages":[{"name":"github-actions-runner","installed_version":"2.311.0","fixed_version":"2.316.0"}],"exploit_available":false,"kev_listed":false,"epss_score":0.173,"attack_vector":"network","auth_required":true,"description":"CI/CD runner exposes AWS_SECRET_ACCESS_KEY and DATABASE_URL in build logs. 3 production secrets detected."},{"id":"CVE-2023-6246","title":"glibc heap overflow — local privilege escalation","cvss_score":7.4,"severity":"high","affected_hosts":["postgres-primary","redis-cache-prod"],"affected_packages":[{"name":"libc6","installed_version":"2.35","fixed_version":"2.37"}],"exploit_available":true,"kev_listed":false,"epss_score":0.328,"attack_vector":"local","auth_required":true,"description":"Heap overflow in __vsyslog_internal. Local attacker can escalate privileges on database hosts."},{"id":"CVE-2024-6789","title":"Redis unauthenticated command execution","cvss_score":8.6,"severity":"high","affected_hosts":["redis-cache-prod"],"affected_packages":[{"name":"redis","installed_version":"7.0.8","fixed_version":"7.2.4"}],"exploit_available":false,"kev_listed":false,"epss_score":0.211,"attack_vector":"network","auth_required":false,"description":"Redis accessible without authentication. CONFIG SET can write files anywhere — session tokens at risk."},{"id":"CVE-2024-5678","title":"Insecure deserialisation in admin dashboard","cvss_score":6.5,"severity":"medium","affected_hosts":["admin-panel-int"],"affected_packages":[{"name":"admin-app","installed_version":"3.1.0","fixed_version":"3.2.1"}],"exploit_available":false,"kev_listed":false,"epss_score":0.112,"attack_vector":"network","auth_required":true,"description":"Insecure Java deserialisation in admin session handling. Requires admin auth."},{"id":"CVE-2023-44487","title":"HTTP/2 Rapid Reset — distributed denial of service","cvss_score":7.5,"severity":"medium","affected_hosts":["nginx-ingress","payments-api-prod","media-service-prod"],"affected_packages":[{"name":"nginx","installed_version":"1.24.0","fixed_version":"1.25.3"}],"exploit_available":true,"kev_listed":true,"epss_score":0.581,"attack_vector":"network","auth_required":false,"description":"HTTP/2 Rapid Reset allows stream flooding causing DoS on all public-facing HTTP/2 endpoints."},{"id":"CVE-2024-0229","title":"OpenSSL out-of-bounds write — TLS handshake DoS","cvss_score":6.5,"severity":"medium","affected_hosts":["nginx-ingress"],"affected_packages":[{"name":"openssl","installed_version":"3.0.10","fixed_version":"3.0.13"}],"exploit_available":false,"kev_listed":false,"epss_score":0.089,"attack_vector":"network","auth_required":false,"description":"Out-of-bounds write in OpenSSL TLS handshake can crash the nginx-ingress process."},{"id":"CVE-2023-32697","title":"SQLite integer overflow in FTS3","cvss_score":7.8,"severity":"medium","affected_hosts":["reporting-api-int","admin-panel-int"],"affected_packages":[{"name":"sqlite3","installed_version":"3.39.4","fixed_version":"3.42.0"}],"exploit_available":false,"kev_listed":false,"epss_score":0.194,"attack_vector":"network","auth_required":false,"description":"Integer overflow in SQLite FTS3. Crafted SQL queries trigger heap corruption."},{"id":"CVE-2024-2256","title":"PostgreSQL row security bypass — data exfiltration","cvss_score":5.4,"severity":"medium","affected_hosts":["postgres-primary"],"affected_packages":[{"name":"postgresql","installed_version":"15.3","fixed_version":"15.6"}],"exploit_available":false,"kev_listed":false,"epss_score":0.143,"attack_vector":"network","auth_required":true,"description":"Row Security Policy bypass allows authenticated low-privilege users to read rows they should not access."},{"id":"CVE-2023-2253","title":"Harbor registry path traversal — image manipulation","cvss_score":5.0,"severity":"medium","affected_hosts":["ci-cd-runner"],"affected_packages":[{"name":"harbor","installed_version":"2.7.1","fixed_version":"2.8.2"}],"exploit_available":false,"kev_listed":false,"epss_score":0.087,"attack_vector":"network","auth_required":true,"description":"Path traversal in Harbor registry allows overwriting other users' container images."},{"id":"CVE-2024-1234","title":"Node.js prototype pollution via lodash","cvss_score":7.3,"severity":"medium","affected_hosts":["auth-service-prod","reporting-api-int"],"affected_packages":[{"name":"lodash","installed_version":"4.17.19","fixed_version":"4.17.21"}],"exploit_available":true,"kev_listed":false,"epss_score":0.261,"attack_vector":"network","auth_required":false,"description":"Prototype pollution in lodash merge/set allows modification of Object prototype, potentially leading to RCE."}],"compliance_flags":[{"framework":"PCI-DSS","control":"6.3.3","failing_vulns":["CVE-2024-3094","CVE-2022-22965","CVE-2021-44228"],"status":"FAIL"},{"framework":"SOC2","control":"CC7.1","failing_vulns":["CVE-2024-1337","CVE-2024-9999","CVE-2024-6789"],"status":"FAIL"},{"framework":"ISO27001","control":"A.12.6.1","failing_vulns":["CVE-2024-3094","CVE-2023-4863","CVE-2024-3400"],"status":"FAIL"}]};
    startAnalysis(DEMO, 'sample-vuln-report.json');
  }

  /* ── Start Analysis ── */
  function startAnalysis(rawData, filename) {
    const loading = document.getElementById('loading-overlay');
    if (loading) loading.classList.add('show');

    const progs = [12,28,46,64,82,100];
    const steps = ['st0','st1','st2','st3','st4','st5'];
    let i = 0;

    function tick() {
      if (i > 0) {
        const prev = document.getElementById(steps[i-1]);
        if (prev) { prev.classList.remove('active'); prev.classList.add('done'); prev.querySelector('.sdot')?.classList.remove('spin'); }
      }
      if (i < steps.length) {
        const el = document.getElementById(steps[i]);
        if (el) { el.classList.add('active'); el.querySelector('.sdot')?.classList.add('spin'); }
        const prog = document.getElementById('prog-fill');
        if (prog) prog.style.width = progs[i] + '%';
        i++;
        setTimeout(tick, 480 + Math.random() * 280);
      } else {
        setTimeout(() => {
          const processed = RiskEngine.processReport(rawData);
          REPORT = processed;
          VULNS  = processed.vulns;

          if (loading) loading.classList.remove('show');
          document.getElementById('upload-section')?.classList.add('hidden');
          document.getElementById('dashboard-section')?.classList.remove('hidden');

          document.getElementById('hdr-filename').textContent = filename;
          document.getElementById('hdr-org').textContent = rawData.report_metadata?.organization || '';

          renderAll();
          window._zenthraCachedReport = processed;
          localStorage.setItem('zenthra_report', JSON.stringify(rawData));
          ZenChat.setReport(processed);
          // Update chat status
          var st = document.getElementById('chat-status');
          if (st) st.textContent = '● ' + (processed.vulns||[]).length + ' vulns loaded — ask me anything';
          updateFilterLabels();
          toast(`Report loaded — ${VULNS.length} vulnerabilities analyzed`);
        if (typeof ZenAlarm !== 'undefined') ZenAlarm.start(processed);
        // Show report button and update its label
        if (typeof showReportBtn === 'function') showReportBtn();
        }, 400);
      }
    }
    tick();
  }

  /* ── Render All ── */
  function renderAll() {
    renderStats();
    renderList();
    renderTop5();
    renderExploitSummary();
    renderHeatmap();
    renderFullBrief();
    renderCompliance();
    renderTrends();
    initCharts();
  }

  /* ── Restore from localStorage (no animation) ── */
  function startFromRestored(processed) {
    REPORT = processed;
    VULNS  = processed.vulns;
    updateFilterLabels();
    renderAll();
    toast('Report restored — ' + VULNS.length + ' vulnerabilities');
    if (typeof showReportBtn === 'function') showReportBtn();
  }

  /* ── Stats ── */
  function renderStats() {
    const cnt = s => VULNS.filter(v => v.severity === s).length;
    const kev = VULNS.filter(v => v.kev_listed).length;
    const avg = Math.round(VULNS.reduce((a,v) => a + v.risk, 0) / VULNS.length);
    const cards = [
      { lbl:'Critical',    val: cnt('critical'), sub:'Fix 4–24h',         c:'var(--cr)' },
      { lbl:'High',        val: cnt('high'),     sub:'Fix within 3 days', c:'var(--hi)' },
      { lbl:'Medium',      val: cnt('medium'),   sub:'Plan within 7 days',c:'var(--me)' },
      { lbl:'KEV Listed',  val: kev,             sub:'Actively exploited', c:'var(--cr)' },
      { lbl:'Avg Risk',    val: avg,             sub:'Out of 100',         c:'var(--ac)' },
      { lbl:'Total',       val: VULNS.length,    sub:(REPORT.report_metadata?.total_hosts_scanned||'?')+' hosts', c:'var(--info)' },
    ];
    const el = document.getElementById('stat-cards');
    if (!el) return;
    el.innerHTML = cards.map(c => `
      <div class="stat-card" style="--c:${c.c}">
        <div class="sc-label">${c.lbl}</div>
        <div class="sc-val">${c.val}</div>
        <div class="sc-sub">${c.sub}</div>
      </div>`).join('');
  }

  /* ── Filter Labels ── */
  function updateFilterLabels() {
    ['critical','high','medium','low'].forEach(s => {
      const el = document.getElementById('fb-' + s);
      if (el) el.textContent = s.charAt(0).toUpperCase() + s.slice(1) + ' (' + VULNS.filter(v=>v.severity===s).length + ')';
    });
    const tag = document.getElementById('vuln-count-tag');
    if (tag) tag.textContent = VULNS.length + ' total · ranked by business risk';
  }

  /* ── Filtered Vulns ── */
  function getFiltered() {
    const q = (document.getElementById('vuln-search')?.value || '').toLowerCase();
    return VULNS.filter(v => {
      if (curFilter === 'critical' && v.severity !== 'critical') return false;
      if (curFilter === 'high'     && v.severity !== 'high')     return false;
      if (curFilter === 'medium'   && v.severity !== 'medium')   return false;
      if (curFilter === 'low'      && v.severity !== 'low')      return false;
      if (curFilter === 'kev'      && !v.kev_listed)             return false;
      if (curFilter === 'poc'      && !v.exploit_available)      return false;
      if (q && !v.id.toLowerCase().includes(q) && !v.title.toLowerCase().includes(q) &&
          !(v.affected_hosts||[]).join(' ').toLowerCase().includes(q)) return false;
      return true;
    });
  }

  /* ── Vuln List ── */
  function setFilter(f, btn) {
    curFilter = f;
    document.querySelectorAll('.fb').forEach(b => b.classList.remove('on'));
    btn?.classList.add('on');
    renderList();
    if (typeof updateReportBtnLabel === 'function') updateReportBtnLabel();
  }
  window.setFilter = setFilter; // expose for inline onclick

  function renderList() {
    const list = getFiltered();
    const el = document.getElementById('vuln-list');
    if (!el) return;
    el.innerHTML = list.map(v => `
      <li class="vi${selId === v.id ? ' sel' : ''}" onclick="Dashboard.selectVuln('${v.id}')">
        <span class="sev sev-${v.severity}">${v.severity}</span>
        <div class="vm">
          <h4>${v.id}</h4>
          <div class="vmeta">
            <span class="vtag">${v.title.length > 58 ? v.title.slice(0,58) + '…' : v.title}</span>
            <span class="vtag"> · ${(v.affected_hosts||[]).join(', ')}</span>
            ${v.kev_listed ? '<span class="vtag kev"> · ⚡ KEV</span>' : ''}
            ${v.exploit_available && !v.kev_listed ? '<span class="vtag poc"> · PoC</span>' : ''}
          </div>
        </div>
        <div class="risk-score">
          <div class="rs-val" style="color:${v.risk>=85?'var(--cr)':v.risk>=65?'var(--hi)':v.risk>=45?'var(--me)':'var(--lo)'}">${v.risk}</div>
          <div class="rs-lbl">risk</div>
        </div>
        <span class="sla ${v.slaClass}">${v.sla}</span>
      </li>`).join('');
  }

  /* ── Select Vuln Detail ── */
  function selectVuln(id) {
    selId = id; renderList();
    const v = VULNS.find(x => x.id === id);
    if (!v) return;

    const panel = document.getElementById('detail-panel');
    if (panel) panel.style.display = 'block';

    document.getElementById('d-title').textContent = v.id + ' — ' + v.title;

    // Overview
    var pkg = v.affected_packages && v.affected_packages[0];
    var fixCmd = (typeof PlaybookEngine !== 'undefined' && pkg) ? PlaybookEngine.getFixCommand(pkg.name) : null;
    var quickFix = fixCmd ? fixCmd.cmd.split('\n')[0] : (pkg ? 'Upgrade ' + pkg.name + ' to ' + pkg.fixed_version : '');
    document.getElementById('dt-ov').innerHTML =
      '<div class="meta-grid">' +
        '<div class="mc"><div class="mc-lbl">CVSS</div><div class="mc-val" style="color:var(--cr)">' + v.cvss_score + '</div></div>' +
        '<div class="mc"><div class="mc-lbl">Business Risk</div><div class="mc-val" style="color:var(--ac)">' + v.risk + '/100</div></div>' +
        '<div class="mc"><div class="mc-lbl">Hosts</div><div class="mc-vals">' + (v.affected_hosts||[]).join(', ') + '</div></div>' +
        '<div class="mc"><div class="mc-lbl">SLA</div><div class="mc-vals" style="color:var(--cr)">' + v.sla + '</div></div>' +
        '<div class="mc"><div class="mc-lbl">Vector</div><div class="mc-vals">' + (v.attack_vector||'N/A') + '</div></div>' +
        '<div class="mc"><div class="mc-lbl">Auth Required</div><div class="mc-vals" style="color:' + (v.auth_required?'var(--lo)':'var(--cr)') + '">' + (v.auth_required?'Yes':'No') + '</div></div>' +
      '</div>' +
      '<div class="desc-box">' + (v.description||'No description available.') + '</div>' +
      (pkg && quickFix ? '<div style="margin-top:12px;padding:10px 14px;background:var(--s2);border-radius:8px;border:1px solid var(--bd);">' +
        '<div style="font-size:10px;color:var(--mu);text-transform:uppercase;letter-spacing:.07em;margin-bottom:6px;">Quick fix command</div>' +
        '<code style="font-size:12px;color:var(--lo);font-family:var(--font-mono);display:block;word-break:break-all;">' + quickFix.replace(/</g,'&lt;').replace(/>/g,'&gt;') + '</code>' +
        '<div style="margin-top:6px;font-size:11px;color:var(--mu)">' + pkg.name + ' ' + pkg.installed_version + ' → <strong style="color:var(--lo)">' + pkg.fixed_version + '</strong></div>' +
      '</div>' : '') +
      '<div style="margin-top:14px;display:flex;gap:8px;">' +
        '<a href="playbooks.html" style="font-family:var(--font-mono);font-size:11px;padding:7px 14px;border-radius:7px;background:rgba(var(--ac-rgb),.1);color:var(--ac);border:1px solid rgba(var(--ac-rgb),.3);text-decoration:none;">📋 Full playbook →</a>' +
      '</div>';

    // AI Analysis
    document.getElementById('dt-ai').innerHTML = `
      <div class="ai-box" style="font-size:12px;line-height:1.75">${v.aiReason}</div>
      <div style="margin-top:14px">
        <div style="font-size:11px;color:var(--ac);text-transform:uppercase;letter-spacing:.07em;margin-bottom:10px">🔴 Immediate actions</div>
        ${(v.immediateActions||[]).map(a => `
          <div style="display:flex;gap:10px;padding:9px 13px;background:var(--s2);border-radius:8px;margin-bottom:7px;border:1px solid var(--bd)">
            <span style="font-size:9px;font-weight:700;padding:2px 7px;border-radius:4px;flex-shrink:0;align-self:flex-start;margin-top:1px;
              background:${a.priority==='IMMEDIATE'?'rgba(255,63,63,.2)':a.priority==='URGENT'?'rgba(255,63,63,.15)':'rgba(var(--ac-rgb),.1)'};
              color:${a.priority==='IMMEDIATE'||a.priority==='URGENT'?'var(--cr)':'var(--ac)'}">${a.priority}</span>
            <div style="font-size:12px;line-height:1.5">
              <div style="font-weight:500">${a.action}</div>
              <div style="color:var(--mu);font-size:11px;margin-top:2px">${a.detail}</div>
            </div>
          </div>`).join('')}
      </div>`;

    // Exploit Intel
    document.getElementById('dt-ex').innerHTML = `
      <div class="exrow"><span class="exlbl">KEV Listed</span><span class="exval ${v.kev_listed?'d':'s'}">${v.kev_listed?'Yes — CISA confirmed':'No'}</span></div>
      <div class="exrow"><span class="exlbl">Public PoC / Exploit</span><span class="exval ${v.exploit_available?'w':'s'}">${v.exploit_available?'Available':'None known'}</span></div>
      <div class="exrow"><span class="exlbl">Auth Required</span><span class="exval ${v.auth_required?'s':'d'}">${v.auth_required?'Yes':'No — unauthenticated'}</span></div>
      <div class="exrow"><span class="exlbl">EPSS Score</span><span class="exval n">${v.epss_score!=null?((v.epss_score)*100).toFixed(1)+'%':'N/A'}</span></div>
      <div class="exrow"><span class="exlbl">Attack Vector</span><span class="exval n">${v.attack_vector||'Unknown'}</span></div>`;

    // Fix Steps
    document.getElementById('dt-fx').innerHTML = (v.fixSteps||[]).map((s,i) => `
      <div class="fix-item"><span class="fix-num">${String(i+1).padStart(2,'0')}</span><span>${s}</span></div>`).join('');

    dTab('ov', document.querySelector('.dtab'));
    panel?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

    // Ask chatbot for immediate analysis
    setTimeout(() => {
      const chatOpen = document.getElementById('chat-panel')?.classList.contains('open');
      if (!chatOpen) {
        ZenChat.toggle();
        ZenChat.send(`What are the immediate actions for ${v.id}?`);
      }
    }, 600);
  }
  window.Dashboard = { selectVuln };

  function dTab(name, btn) {
    document.querySelectorAll('.dtab').forEach(t => t.classList.remove('on'));
    document.querySelectorAll('.dsec').forEach(s => s.classList.remove('on'));
    btn?.classList.add('on');
    document.getElementById('dt-' + name)?.classList.add('on');
  }
  window.dTab = dTab;

  /* ── Top 5 ── */
  function renderTop5() {
    const el = document.getElementById('top5-brief');
    if (!el) return;
    el.innerHTML = VULNS.slice(0,5).map((v,i) => `
      <div class="brief-item">
        <span class="brief-num">${String(i+1).padStart(2,'0')}</span>
        <div class="brief-txt">
          <strong>${v.id}</strong> — ${v.title.length>52?v.title.slice(0,52)+'…':v.title}
          <span class="brief-sub">${(v.affected_hosts||[]).join(', ')} · SLA: ${v.sla}${v.kev_listed?' · ⚡ KEV':''}</span>
        </div>
      </div>`).join('');
  }

  /* ── Exploit Summary ── */
  function renderExploitSummary() {
    const el = document.getElementById('exploit-summary');
    if (!el) return;
    const kev  = VULNS.filter(v => v.kev_listed).length;
    const poc  = VULNS.filter(v => v.exploit_available && !v.kev_listed).length;
    const none = VULNS.length - kev - poc;
    el.innerHTML = `
      <div class="exploit-row"><span style="color:var(--mu)">KEV-listed (CISA)</span><span style="color:var(--cr)">${kev} confirmed</span></div>
      <div class="exploit-row"><span style="color:var(--mu)">Public PoC</span><span style="color:var(--hi)">${poc} CVEs</span></div>
      <div class="exploit-row"><span style="color:var(--mu)">No known exploit</span><span style="color:var(--lo)">${none} CVEs</span></div>
      <div class="exploit-row"><span style="color:var(--mu)">Unauthenticated</span><span style="color:var(--cr)">${VULNS.filter(v=>!v.auth_required).length} CVEs</span></div>`;
  }

  /* ── Heatmap ── */
  function renderHeatmap() {
    const sevRows = ['critical','high','medium','low'];
    const expCols = ['air-gapped','internal','dmz','internet'];
    const colorMap = {
      'critical-internet':'#ff3f3f','critical-dmz':'#ff5555','critical-internal':'#ff6622','critical-air-gapped':'#ff8c00',
      'high-internet':'#ff6622','high-dmz':'#ff8c00','high-internal':'#f5c518','high-air-gapped':'#22d3a1',
      'medium-internet':'#f5c518','medium-dmz':'#f5c518','medium-internal':'#22d3a1','medium-air-gapped':'#22d3a1',
      'low-internet':'#22d3a1','low-dmz':'#22d3a1','low-internal':'rgba(var(--ac-rgb),.1)','low-air-gapped':'rgba(var(--ac-rgb),.05)'
    };
    const counts = {};
    VULNS.forEach(v => {
      const hosts = (v.affected_hosts||[]).map(h => {
        const a = (REPORT.asset_inventory||[]).find(x=>x.host===h)||{exposure:'internal'};
        return a.exposure;
      });
      const order = ['air-gapped','internal','dmz','internet'];
      const maxExp = hosts.reduce((acc,e) => order.indexOf(e) > order.indexOf(acc) ? e : acc, 'internal');
      const key = v.severity + '-' + maxExp;
      counts[key] = (counts[key]||0)+1;
    });

    const el = document.getElementById('heatmap-grid');
    if (!el) return;
    let html = `<div class="hm-label"></div>${expCols.map(c=>`<div class="hm-label col">${c}</div>`).join('')}`;
    sevRows.forEach(sev => {
      html += `<div class="hm-label row">${sev}</div>`;
      expCols.forEach(exp => {
        const key = sev + '-' + exp;
        const count = counts[key] || 0;
        const bg = colorMap[key] || 'rgba(255,255,255,0.03)';
        const size = count ? Math.min(36, 12 + count * 5) : 0;
        html += `<div class="hm-cell" title="${count} vuln(s): ${sev}/${exp}">
          ${count ? `<div class="hm-dot" style="width:${size}px;height:${size}px;background:${bg};font-size:${size>22?11:9}px">${count}</div>` : ''}
        </div>`;
      });
    });
    el.innerHTML = html;
  }

  /* ── Full Brief ── */
  function renderFullBrief() {
    const el = document.getElementById('full-brief');
    if (!el) return;
    const kev  = VULNS.filter(v => v.kev_listed).length;
    const crit = VULNS.filter(v => v.severity === 'critical');
    el.innerHTML = `
      <div class="ai-box" style="font-size:12px;line-height:1.8;margin-bottom:22px">
        <strong>${REPORT.report_metadata?.organization||'Your org'}</strong> has <strong>${VULNS.length} vulnerabilities</strong> across ${REPORT.report_metadata?.total_hosts_scanned||'multiple'} hosts.
        ${crit.length} critical, ${kev} actively exploited (KEV). Immediate patching of
        ${crit.slice(0,3).map(v=>'<strong>'+v.id+'</strong>').join(', ')} is required.
      </div>
      <div style="font-size:11px;color:var(--ac);text-transform:uppercase;letter-spacing:.08em;margin-bottom:12px">Prioritised remediation plan</div>
      ${VULNS.filter(v=>v.severity==='critical'||v.severity==='high').map((v,i) => `
        <div class="brief-item">
          <span class="brief-num">${String(i+1).padStart(2,'0')}</span>
          <div class="brief-txt">
            <strong>${v.id}</strong> · ${v.title}
            <span class="brief-sub">Host: ${(v.affected_hosts||[]).join(', ')} · CVSS:${v.cvss_score}→Risk:${v.risk} · SLA:${v.sla}${v.kev_listed?' · ⚡ KEV':v.exploit_available?' · PoC':''}</span>
          </div>
        </div>`).join('')}`;

    // SLA breakdown
    const slaEl = document.getElementById('sla-breakdown');
    if (slaEl) {
      const s24  = VULNS.filter(v => v.slaClass === 'sla-24').length;
      const s3d  = VULNS.filter(v => v.slaClass === 'sla-3d').length;
      const s7d  = VULNS.filter(v => v.slaClass === 'sla-7d').length;
      const smon = VULNS.filter(v => v.slaClass === 'sla-mon').length;
      const total = VULNS.length;
      slaEl.innerHTML = [
        {l:'4–24h',n:s24,c:'var(--cr)'},{l:'3 days',n:s3d,c:'var(--hi)'},
        {l:'7 days',n:s7d,c:'var(--me)'},{l:'Monitor',n:smon,c:'var(--lo)'}
      ].map(r=>`<div class="trow"><span class="tlbl" style="color:${r.c}">${r.l}</span><div class="ttrack"><div class="tfill" style="width:${r.n/total*100}%;background:${r.c}"></div></div><span class="tcnt">${r.n}</span></div>`).join('');
    }
  }

  /* ── Compliance ── */
  function renderCompliance() {
    const el = document.getElementById('comp-list');
    if (!el) return;
    const flags = REPORT.compliance_flags || [];
    const known = flags.map(f => f.framework);
    const pass  = ['PCI-DSS','SOC2','ISO27001','HIPAA','NIST'].filter(f => !known.includes(f));
    el.innerHTML =
      flags.map(f => `
        <div class="comp-row">
          <div>
            <div style="font-weight:500;margin-bottom:3px">${f.framework} — ${f.control}</div>
            <div style="font-size:11px;color:var(--mu)">${f.failing_vulns.length} failing: ${f.failing_vulns.slice(0,3).join(', ')}${f.failing_vulns.length>3?'…':''}</div>
          </div>
          <span class="comp-badge comp-fail">FAIL</span>
        </div>`).join('') +
      pass.map(f => `
        <div class="comp-row">
          <div><div style="font-weight:500">${f}</div><div style="font-size:11px;color:var(--mu)">No failing controls detected</div></div>
          <span class="comp-badge comp-pass">PASS</span>
        </div>`).join('');
  }

  /* ── Trends ── */
  function renderTrends() {
    const sevEl = document.getElementById('sev-bars');
    if (sevEl) {
      sevEl.innerHTML = ['critical','high','medium','low'].map(s => {
        const n = VULNS.filter(v => v.severity === s).length;
        const pct = Math.round(n / VULNS.length * 100);
        const col = s==='critical'?'var(--cr)':s==='high'?'var(--hi)':s==='medium'?'var(--me)':'var(--lo)';
        return `<div class="trow"><span class="tlbl" style="color:${col}">${s}</span><div class="ttrack"><div class="tfill" style="width:${pct}%;background:${col}"></div></div><span class="tcnt">${n}</span></div>`;
      }).join('');
    }

    const hostsEl = document.getElementById('top-hosts');
    if (hostsEl) {
      const hc = {};
      VULNS.forEach(v => (v.affected_hosts||[]).forEach(h => hc[h] = (hc[h]||0) + 1));
      const sorted = Object.entries(hc).sort((a,b) => b[1]-a[1]).slice(0,6);
      const max = sorted[0]?.[1] || 1;
      hostsEl.innerHTML = sorted.map(([h,n]) => `
        <div class="trow"><span class="tlbl">${h}</span><div class="ttrack"><div class="tfill" style="width:${n/max*100}%;background:var(--ac)"></div></div><span class="tcnt">${n}</span></div>`).join('');
    }
  }

  /* ── Charts ── */
  function destroyChart(id) { if (charts[id]) { charts[id].destroy(); delete charts[id]; } }

  function initCharts() {
    if (typeof Chart === 'undefined') return;
    const fontCfg = { family: "'IBM Plex Mono', monospace", size: 11 };
    const muColor = getComputedStyle(document.documentElement).getPropertyValue('--mu').trim() || '#5a6a8a';
    const gridColor = 'rgba(255,255,255,0.04)';

    const axisOpts = {
      ticks: { color: muColor, font: fontCfg },
      grid: { color: gridColor }
    };

    // Severity doughnut
    destroyChart('chart-sev');
    const sevCanvas = document.getElementById('chart-sev');
    if (sevCanvas) {
      charts['chart-sev'] = new Chart(sevCanvas, {
        type: 'doughnut',
        data: {
          labels: ['Critical','High','Medium','Low'],
          datasets: [{ data: ['critical','high','medium','low'].map(s=>VULNS.filter(v=>v.severity===s).length),
            backgroundColor:['rgba(255,63,63,.7)','rgba(255,140,0,.7)','rgba(245,197,24,.7)','rgba(34,211,161,.7)'],
            borderColor:'rgba(255,255,255,0.04)', borderWidth:1 }]
        },
        options: { responsive:true, cutout:'66%',
          plugins:{ legend:{ display:true, position:'bottom', labels:{ color:muColor, font:fontCfg, padding:14 }}}
        }
      });
    }

    // Scatter: CVSS vs Risk
    destroyChart('chart-scatter');
    const scatterCanvas = document.getElementById('chart-scatter');
    if (scatterCanvas) {
      charts['chart-scatter'] = new Chart(scatterCanvas, {
        type: 'scatter',
        data: { datasets:[{ label:'CVEs',
          data: VULNS.map(v=>({ x:v.cvss_score, y:v.risk, label:v.id })),
          backgroundColor: VULNS.map(v=>v.severity==='critical'?'rgba(255,63,63,.7)':v.severity==='high'?'rgba(255,140,0,.7)':'rgba(245,197,24,.6)'),
          pointRadius:5, pointHoverRadius:8 }]
        },
        options: { responsive:true,
          plugins:{ legend:{display:false}, tooltip:{callbacks:{label:ctx=>`${ctx.raw.label}: CVSS ${ctx.raw.x} → Risk ${ctx.raw.y}`}}},
          scales:{
            x:{...axisOpts, title:{display:true,text:'CVSS Score',color:muColor,font:fontCfg}},
            y:{...axisOpts, title:{display:true,text:'Business Risk',color:muColor,font:fontCfg}}
          }
        }
      });
    }

    // Risk histogram
    destroyChart('chart-risk');
    const riskCanvas = document.getElementById('chart-risk');
    if (riskCanvas) {
      const buckets = Array(10).fill(0);
      VULNS.forEach(v => { buckets[Math.min(9, Math.floor(v.risk/10))]++; });
      charts['chart-risk'] = new Chart(riskCanvas, {
        type:'bar',
        data:{ labels:['0-9','10-19','20-29','30-39','40-49','50-59','60-69','70-79','80-89','90+'],
          datasets:[{ data:buckets, backgroundColor:buckets.map((_,i)=>i>=8?'rgba(255,63,63,.7)':i>=6?'rgba(255,140,0,.6)':i>=4?'rgba(245,197,24,.5)':'rgba(34,211,161,.4)'), borderRadius:4, borderSkipped:false }]
        },
        options:{ responsive:true, plugins:{legend:{display:false}}, scales:{ x:axisOpts, y:axisOpts }}
      });
    }

    // Compliance radar
    destroyChart('chart-comp');
    const compCanvas = document.getElementById('chart-comp');
    if (compCanvas) {
      const flags = REPORT.compliance_flags || [];
      const compLabels = ['PCI-DSS','SOC2','ISO27001','HIPAA','NIST'];
      charts['chart-comp'] = new Chart(compCanvas, {
        type:'radar',
        data:{ labels:compLabels,
          datasets:[{ data:compLabels.map(f=>(flags.find(x=>x.framework===f)?.failing_vulns?.length||0)),
            backgroundColor:'rgba(255,63,63,.12)', borderColor:'rgba(255,63,63,.55)',
            pointBackgroundColor:'rgba(255,63,63,.8)', borderWidth:1.5 }]
        },
        options:{ responsive:true,
          scales:{ r:{ ticks:{color:muColor,backdropColor:'transparent',font:fontCfg}, grid:{color:'rgba(255,255,255,0.06)'}, angleLines:{color:'rgba(255,255,255,0.06)'}, pointLabels:{color:muColor,font:fontCfg} }},
          plugins:{legend:{display:false}}
        }
      });
    }
  }

  /* ── NL Query ── */
  function runNL(q) {
    const lower = q.toLowerCase();
    const fbs = document.querySelectorAll('.fb');
    if (lower.includes('kev') || lower.includes('exploit')) { setFilter('kev', fbs[5]); }
    else if (lower.includes('critical')) { setFilter('critical', fbs[1]); }
    else if (lower.includes('high'))     { setFilter('high',     fbs[2]); }
    else if (lower.includes('medium'))   { setFilter('medium',   fbs[3]); }
    else if (lower.includes('poc'))      { setFilter('poc',      fbs[6]); }
    switchView('triage', document.querySelectorAll('.ntab')[0]);
    // Also forward to chatbot
    ZenChat.send(q);
  }
  window.runNL = () => {
    const input = document.getElementById('nl-input');
    if (input?.value?.trim()) { runNL(input.value.trim()); input.value = ''; }
  };

  /* ── Nav ── */
  function switchView(name, btn) {
    document.querySelectorAll('.ntab').forEach(t => t.classList.remove('on'));
    document.querySelectorAll('.view').forEach(v => v.classList.remove('on'));
    btn?.classList.add('on');
    document.getElementById('v-' + name)?.classList.add('on');
    setTimeout(initCharts, 60);
  }
  window.switchView = switchView;

  /* ── Copy ── */
  window.copyBrief = () => {
    const txt = VULNS.slice(0,5).map((v,i)=>`${i+1}. ${v.id} — ${v.title}\n   Risk: ${v.risk}/100 | SLA: ${v.sla}`).join('\n\n');
    navigator.clipboard.writeText(txt).then(() => toast('Brief copied!')).catch(() => {});
  };
  window.copyFullBrief = () => {
    const txt = VULNS.filter(v=>v.severity==='critical'||v.severity==='high')
      .map((v,i)=>`${i+1}. [${v.severity.toUpperCase()}] ${v.id} — ${v.title}\n   Risk: ${v.risk}/100 | SLA: ${v.sla}${v.kev_listed?' | ⚡ KEV':''}`)
      .join('\n\n');
    navigator.clipboard.writeText(txt).then(() => toast('Full brief copied!')).catch(() => {});
  };

  /* ── Close Detail ── */
  window.closeDetail = () => {
    selId = null; renderList();
    const el = document.getElementById('detail-panel');
    if (el) el.style.display = 'none';
  };

  /* ── Public API ── */
  return { loadDemo, startAnalysis, startFromRestored, renderList, setFilter, toast,
    getFiltered: getFiltered,
    getCurFilter: function() { return curFilter; }
  };
})();
