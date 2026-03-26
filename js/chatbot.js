/* ═══════════════════════════════════════════════════════════════
   ZENTHRA AI — Streaming Chatbot
   Core engine (callAI, streamMsg, appendMsg, mdToHtml, escHtml)
   taken directly from the Antigravity / Aldrin project.
   Wired to Zenthra's HTML IDs and report context system.
═══════════════════════════════════════════════════════════════ */

var ZenChat = (function () {

  /* ── Config (from Aldrin project) ── */
  /* Keys loaded from js/config.js (gitignored) */
  var CONFIG = {
    API_KEY:   (typeof ZENTHRA_CONFIG !== 'undefined' && ZENTHRA_CONFIG.OPENROUTER_API_KEY) || '',
    API_URL:   'https://openrouter.ai/api/v1/chat/completions',
    MODEL:     'meta-llama/llama-3.3-70b-instruct',
    SITE_URL:  'https://zenthra.agilisium.com',
    SITE_NAME: 'Zenthra \u00b7 Agilisium Security'
  };

  /* ── State ── */
  var isOpen      = false;
  var isBusy      = false;
  var report      = null;
  var chatHistory = [];   /* [{role, content}] — same as Aldrin STATE.chatHistory */

  /* ── Data accessors ── */
  function V() { return (report && report.vulns)            || []; }
  function M() { return (report && report.report_metadata)  || {}; }
  function A() { return (report && report.asset_inventory)  || []; }
  function C() { return (report && report.compliance_flags) || []; }

  /* ══════════════════════════════════════════════
     BUILD SYSTEM PROMPT
     Zenthra-specific: injects report context so
     the model answers about the actual loaded data
  ══════════════════════════════════════════════ */
  function buildSystemPrompt() {
    var vs   = V();
    var m    = M();
    var comp = C();

    var reportCtx = '';
    if (vs.length) {
      var topVulns = vs.slice(0, 12).map(function(v) {
        return v.id +
          '(cvss:'  + v.cvss_score +
          ',risk:'  + v.risk +
          ',sev:'   + v.severity +
          ',kev:'   + (v.kev_listed   ? 'yes' : 'no') +
          ',auth:'  + (v.auth_required ? 'yes' : 'no') +
          ',sla:'   + v.sla +
          ',hosts:' + (v.affected_hosts || []).join('+') + ')';
      }).join('; ');

      var compStr = comp.map(function(c) {
        return c.framework + ':' + c.status +
          '(' + (c.failing_vulns || []).slice(0, 3).join(',') + ')';
      }).join(', ');

      reportCtx = [
        '',
        '=== LOADED VULNERABILITY REPORT ===',
        'Organisation: '      + (m.organization || 'unknown'),
        'Scanner: '           + (m.scanner || 'Zenthra'),
        'Hosts scanned: '     + (m.total_hosts_scanned || vs.length),
        'Total vulns: '       + vs.length,
        'Critical: '          + vs.filter(function(v) { return v.severity === 'critical'; }).length,
        'High: '              + vs.filter(function(v) { return v.severity === 'high'; }).length,
        'KEV-listed: '        + vs.filter(function(v) { return v.kev_listed; }).length,
        'Exploitable: '       + vs.filter(function(v) { return v.exploit_available || v.kev_listed; }).length,
        'Avg risk score: '    + Math.round(vs.reduce(function(a, v) { return a + v.risk; }, 0) / vs.length) + '/100',
        'Top 3 fix now: '     + vs.slice(0, 3).map(function(v) { return v.id; }).join(', '),
        'Compliance: '        + (compStr || 'not mapped'),
        'All vulnerabilities: ' + topVulns,
        '=== END REPORT ==='
      ].join('\n');
    }

    return [
      'You are Zenthra AI, an elite cybersecurity intelligence agent by Agilisium Security.',
      'You analyse vulnerability reports, answer security questions, and generate remediation plans.',
      '',
      'HOW YOU SCORE RISK (Zenthra formula):',
      'Business Risk = CVSS\u00d77 + KEV(+25) + PublicExploit(+12) + EPSS>80%(+10) + NoAuth(+8) + InternetFacing(+15) + CriticalAsset(+12), capped at 100.',
      'This is why a CVSS 7.5 on a payment gateway scores 100 but same CVSS on a dev laptop scores 47.',
      '',
      'YOUR CAPABILITIES:',
      '- Answer any cybersecurity question accurately (SQLi, CSRF, RCE, SSTI, SSRF, XSS, LFI, XXE, KEV, CVSS, EPSS\u2026)',
      '- Analyse the loaded vulnerability report when one is present',
      '- Generate a full vulnerability report from a plain-English infrastructure description (output raw JSON)',
      '- Give remediation plans with exact shell commands',
      '- Explain compliance requirements (PCI-DSS, SOC2, ISO27001, HIPAA, NIST)',
      '- Generate 24-hour incident response plans',
      '',
      'RULES:',
      '- Never hallucinate CVE IDs or CVSS scores \u2014 only state facts you are confident about',
      '- If unsure of a specific CVE number say so rather than guess',
      '- Use markdown: **bold**, `code`, ```blocks```, ## headers, bullet lists',
      '- Be concise but thorough \u2014 responses should feel like a senior security engineer wrote them',
      '- When the user describes infrastructure with vulnerabilities, output ONLY raw JSON (no fences, no explanation)',
      reportCtx
    ].join('\n');
  }

  /* ══════════════════════════════════════════════
     callAI — from Aldrin project (unchanged logic)
     Adapted: uses CONFIG object, returns Response
  ══════════════════════════════════════════════ */
  function callAI(messages) {
    return fetch(CONFIG.API_URL, {
      method:  'POST',
      headers: {
        'Authorization': 'Bearer ' + CONFIG.API_KEY,
        'HTTP-Referer':  CONFIG.SITE_URL,
        'X-Title':       CONFIG.SITE_NAME,
        'Content-Type':  'application/json'
      },
      body: JSON.stringify({
        model:       CONFIG.MODEL,
        messages:    messages,
        stream:      true,
        temperature: 0.75,
        max_tokens:  1100,
        top_p:       0.9
      })
    }).then(function(res) {
      if (!res.ok) {
        return res.json().catch(function() { return {}; }).then(function(e) {
          throw new Error((e.error && e.error.message) || ('HTTP ' + res.status));
        });
      }
      return res;
    });
  }

  /* ══════════════════════════════════════════════
     streamMsg — from Aldrin project
     Adapted: uses Zenthra's 'chat-messages' ID
     and msg/bot CSS classes instead of aldrin's
  ══════════════════════════════════════════════ */
  function streamMsg(res) {
    var container = document.getElementById('chat-messages');
    if (!container) return Promise.resolve('');

    /* Build message bubble — aldrin structure */
    var wrap = document.createElement('div');
    wrap.className = 'chat-msg agent-msg';
    wrap.innerHTML =
      '<div class="msg-av agent-av">\u2B21</div>' +
      '<div class="msg-bubble agent-bubble">' +
        '<div class="stream-content"></div>' +
        '<span class="cursor"></span>' +
        '<div class="msg-time">Zenthra AI \u00b7 just now</div>' +
      '</div>';
    container.appendChild(wrap);
    scrollChat();

    var contentEl = wrap.querySelector('.stream-content');
    var cur       = wrap.querySelector('.cursor');
    var reader    = res.body.getReader();
    var dec       = new TextDecoder();
    var full      = '';

    function read() {
      return reader.read().then(function(chunk) {
        if (chunk.done) {
          cur.remove();
          return full;
        }
        var lines = dec.decode(chunk.value, { stream: true }).split('\n');
        for (var i = 0; i < lines.length; i++) {
          var line = lines[i];
          if (!line.startsWith('data:')) continue;
          var d = line.slice(5).trim();
          if (d === '[DONE]') continue;
          try {
            var parsed = JSON.parse(d);
            var delta  = (parsed.choices &&
                          parsed.choices[0] &&
                          parsed.choices[0].delta &&
                          parsed.choices[0].delta.content) || '';
            if (delta) {
              full += delta;
              contentEl.innerHTML = mdToHtml(full);
              scrollChat();
            }
          } catch(e) {}
        }
        return read();
      });
    }

    return read().then(function() { return full; });
  }

  /* ══════════════════════════════════════════════
     appendMsg — from Aldrin project
     Adapted: uses Zenthra's 'chat-messages' ID
  ══════════════════════════════════════════════ */
  function appendMsg(role, txt) {
    var c = document.getElementById('chat-messages');
    var d = document.createElement('div');
    if (role === 'user') {
      d.className = 'chat-msg user-msg';
      d.innerHTML =
        '<div class="msg-av user-av">U</div>' +
        '<div class="msg-bubble user-bubble">' +
          '<p>' + escHtml(txt) + '</p>' +
          '<div class="msg-time">You \u00b7 just now</div>' +
        '</div>';
    } else {
      d.className = 'chat-msg agent-msg';
      d.innerHTML =
        '<div class="msg-av agent-av">\u2B21</div>' +
        '<div class="msg-bubble agent-bubble">' +
          '<p>' + txt + '</p>' +
          '<div class="msg-time">Zenthra AI \u00b7 just now</div>' +
        '</div>';
    }
    c.appendChild(d);
    scrollChat();
  }

  /* ══════════════════════════════════════════════
     mdToHtml — from Aldrin project (unchanged)
  ══════════════════════════════════════════════ */
  function mdToHtml(t) {
    return t
      .replace(/```[\w]*\n?([\s\S]*?)```/g, '<pre>$1</pre>')
      .replace(/^### (.+)$/gm, '<h3>$1</h3>')
      .replace(/^## (.+)$/gm,  '<h2>$1</h2>')
      .replace(/^# (.+)$/gm,   '<h2>$1</h2>')
      .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
      .replace(/`([^`]+)`/g,  '<code>$1</code>')
      .replace(/^[-*] (.+)$/gm, '<li>$1</li>')
      .replace(/(<li>[\s\S]+?<\/li>)(?:\n|$)/g, '<ul>$1</ul>')
      .replace(/\n\n/g, '</p><p>')
      .replace(/^(?!<[hucop]|<li|<pre)(.+)$/gm, '<p>$1</p>');
  }

  /* ══════════════════════════════════════════════
     escHtml — from Aldrin project (unchanged)
  ══════════════════════════════════════════════ */
  function escHtml(s) {
    return s
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  /* ══════════════════════════════════════════════
     showTyping / hideTyping — Aldrin pattern
     Adapted: injects typing row into chat-messages
     instead of a separate typingIndicator element
  ══════════════════════════════════════════════ */
  function showTyping() {
    var c = document.getElementById('chat-messages');
    if (!c || document.getElementById('typing-row-el')) return;
    var d = document.createElement('div');
    d.id = 'typing-row-el';
    d.className = 'typing-row';
    d.innerHTML =
      '<div class="msg-av agent-av">\u2B21</div>' +
      '<div class="typing-dots"><span></span><span></span><span></span></div>';
    c.appendChild(d);
    scrollChat();
  }

  function hideTyping() {
    var el = document.getElementById('typing-row-el');
    if (el) el.remove();
  }

  /* ══════════════════════════════════════════════
     scrollChat — from Aldrin project
     Adapted: uses Zenthra's 'chat-messages' ID
  ══════════════════════════════════════════════ */
  function scrollChat() {
    var c = document.getElementById('chat-messages');
    if (c) c.scrollTop = c.scrollHeight;
  }

  /* ══════════════════════════════════════════════
     DETECT JSON REPORT in AI response
     If the model outputs a vulnerability report,
     load it straight into the Zenthra dashboard
  ══════════════════════════════════════════════ */
  function tryLoadReport(text) {
    var t = text.replace(/^```json\s*/i,'').replace(/^```\s*/i,'').replace(/```\s*$/,'').trim();
    var first = t.indexOf('{'), last = t.lastIndexOf('}');
    if (first === -1 || last === -1) return false;
    try {
      var obj = JSON.parse(t.slice(first, last + 1));
      if (!obj.vulnerabilities || !Array.isArray(obj.vulnerabilities) || !obj.vulnerabilities.length) return false;
      /* repair metadata */
      if (!obj.report_metadata) obj.report_metadata = {};
      var meta = obj.report_metadata;
      if (!meta.organization)       meta.organization       = 'Agilisium';
      if (!meta.generated_at)       meta.generated_at       = new Date().toISOString();
      if (!meta.scanner)            meta.scanner            = 'Zenthra AI Agent (OpenRouter)';
      if (!meta.scan_type)          meta.scan_type          = 'full_authenticated';
      if (!meta.target_environment) meta.target_environment = 'production';
      if (!meta.report_id)          meta.report_id          = 'AGENT-' + Date.now();
      if (!Array.isArray(obj.asset_inventory))  obj.asset_inventory  = [];
      if (!Array.isArray(obj.compliance_flags)) obj.compliance_flags = [];
      /* repair assets */
      obj.asset_inventory = obj.asset_inventory.map(function(a) {
        a.host = (a.host || 'host').toLowerCase().replace(/\s+/g,'-').replace(/[^a-z0-9-]/g,'');
        if (!['internet','internal','dmz','air-gapped'].includes(a.exposure)) a.exposure = 'internal';
        if (!['critical','high','medium','low'].includes(a.criticality)) a.criticality = 'medium';
        if (!a.ip)   a.ip   = '10.0.1.' + Math.floor(Math.random()*250+1);
        if (!a.tags) a.tags = [];
        return a;
      });
      var slugs = obj.asset_inventory.map(function(a) { return a.host; });
      /* repair vulns */
      obj.vulnerabilities = obj.vulnerabilities.map(function(v) {
        if (!v.cvss_score || isNaN(v.cvss_score)) v.cvss_score = 7.0;
        v.cvss_score = Math.min(10, Math.max(0, parseFloat(v.cvss_score)));
        if (!['critical','high','medium','low'].includes(v.severity))
          v.severity = v.cvss_score >= 9 ? 'critical' : v.cvss_score >= 7 ? 'high' : 'medium';
        if (!Array.isArray(v.affected_hosts) || !v.affected_hosts.length)
          v.affected_hosts = slugs.slice(0, 1);
        v.affected_hosts = v.affected_hosts.map(function(h) {
          h = (h||'').toLowerCase().replace(/\s+/g,'-').replace(/[^a-z0-9-]/g,'');
          return slugs.includes(h) ? h : (slugs.find(function(s){return s.includes(h.slice(0,4));}) || slugs[0] || 'host');
        });
        if (!Array.isArray(v.affected_packages)||!v.affected_packages.length)
          v.affected_packages = [{name:'package',installed_version:'1.0.0',fixed_version:'1.0.1'}];
        if (typeof v.exploit_available !== 'boolean') v.exploit_available = v.cvss_score >= 8;
        if (typeof v.kev_listed !== 'boolean')        v.kev_listed        = false;
        if (typeof v.epss_score !== 'number'||isNaN(v.epss_score))
          v.epss_score = parseFloat((Math.random()*0.3).toFixed(3));
        if (!['network','local','physical'].includes(v.attack_vector)) v.attack_vector = 'network';
        if (typeof v.auth_required !== 'boolean') v.auth_required = true;
        return v;
      });
      meta.total_vulnerabilities = obj.vulnerabilities.length;
      meta.total_hosts_scanned   = obj.asset_inventory.length;
      localStorage.setItem('zenthra_report', JSON.stringify(obj));
      setTimeout(function() {
        if (typeof runEnrichment === 'function')
          runEnrichment(obj, 'ai-agent-' + new Date().toISOString().slice(0,10) + '.json');
        else if (typeof Dashboard !== 'undefined')
          Dashboard.startAnalysis(obj, 'ai-agent-' + new Date().toISOString().slice(0,10) + '.json');
      }, 900);
      return obj.vulnerabilities.length;
    } catch(e) { return false; }
  }

  /* ══════════════════════════════════════════════
     FAST LOCAL NLU
     Structured data queries on the loaded report
     answered instantly without any API call
  ══════════════════════════════════════════════ */
  function parseQuery(q) {
    var lower = q.toLowerCase().replace(/[?!.,;:]/g,' ').replace(/\s+/g,' ').trim();
    var m;
    var riskGT=null,riskLT=null,cvssGT=null,cvssLT=null;
    if((m=lower.match(/risk(?:\s*score)?\s*(?:greater\s*than|more\s*than|above|over|>|>=)\s*(\d+)/))) riskGT=parseInt(m[1]);
    if((m=lower.match(/risk(?:\s*score)?\s*(?:less\s*than|below|under|<|<=)\s*(\d+)/)))               riskLT=parseInt(m[1]);
    if((m=lower.match(/cvss\s*(?:greater\s*than|above|over|>|>=)\s*(\d+\.?\d*)/)))                    cvssGT=parseFloat(m[1]);
    if((m=lower.match(/cvss\s*(?:less\s*than|below|under|<|<=)\s*(\d+\.?\d*)/)))                      cvssLT=parseFloat(m[1]);

    var slaTier=null;
    if(lower.match(/\b3[\s-]?day|\bthree\s+day/))                                      slaTier='sla-3d';
    else if(lower.match(/\b7[\s-]?day|\bseven\s+day|\bthis\s+week/))                   slaTier='sla-7d';
    else if(lower.match(/\bmonitor\b/))                                                 slaTier='sla-mon';
    else if(lower.match(/\btoday\b|\b24h\b|\basap\b|\burgent\b|\bimmediate/))           slaTier='sla-24';

    var sevs=[];
    if(lower.match(/\bcritical(s)?\b/))                                 sevs.push('critical');
    if(lower.match(/\bhigh(s)?\b/)&&!lower.match(/higher\s*than/))     sevs.push('high');
    if(lower.match(/\bmedium(s)?\b/))                                   sevs.push('medium');
    if(lower.match(/\blow(s)?\b/)&&!lower.match(/lower\s*than/))       sevs.push('low');

    var cveId=null;
    var cm=q.match(/CVE-\d{4}-\d+/i); if(cm) cveId=cm[0].toUpperCase();

    var hostFound=null;
    A().forEach(function(a){ if(lower.indexOf(a.host.toLowerCase())!==-1) hostFound=a.host; });

    var numWords={one:1,two:2,three:3,four:4,five:5,six:6,seven:7,eight:8,ten:10,all:9999,every:9999};
    var wantNum=null;
    var nd=lower.match(/\b(\d+)\b/); if(nd) wantNum=parseInt(nd[1]);
    for(var w in numWords){if(lower.indexOf(w)!==-1){wantNum=numWords[w];break;}}

    var f={
      kev:        !riskGT&&!riskLT&&!!lower.match(/\bkev\b|actively\s*exploit|cisa/),
      exploit:    !riskGT&&!riskLT&&!!lower.match(/\bexploit\b|\bpoc\b/)&&!lower.match(/kev/),
      noAuth:     !!lower.match(/no[\s-]?auth|unauthenticat/),
      summary:    !!lower.match(/\bsummar\b|\boverview\b|\bhow\s*many\b|\btotal\b/),
      irPlan:     !!lower.match(/ir[\s-]?plan|incident\s*resp|24[\s-]?hour\s*plan/),
      compliance: !!lower.match(/\bcompliance\b|\bpci\b|\bsoc\s*2\b|\biso\b|\bhipaa\b/),
      greeting:   /^(hi|hello|hey|good\s*(morning|evening|afternoon))[.\s!?]*$/.test(lower),
      thanks:     /^(thanks?|thank\s*you|cheers|great\s*job|helpful)$/.test(lower),
      bye:        /^(bye|goodbye|later|take\s*care)$/.test(lower)
    };

    return {q:q,lower:lower,cveId:cveId,riskGT:riskGT,riskLT:riskLT,cvssGT:cvssGT,cvssLT:cvssLT,
            slaTier:slaTier,sevs:sevs,hostFound:hostFound,wantNum:wantNum,f:f};
  }

  function isLocalQuery(P) {
    if (!V().length) return false;
    return !!(P.cveId||P.riskGT!==null||P.riskLT!==null||P.cvssGT!==null||P.cvssLT!==null||
              P.sevs.length||P.slaTier||P.f.kev||P.f.exploit||P.f.noAuth||
              P.f.summary||P.f.irPlan||P.f.compliance||P.hostFound);
  }

  /* HTML helpers for local responses */
  function b(t){return '<strong>'+t+'</strong>';}
  function r(t){return '<span style="color:var(--cr);font-weight:600">'+t+'</span>';}
  function g(t){return '<span style="color:var(--lo)">'+t+'</span>';}
  function o(t){return '<span style="color:var(--hi)">'+t+'</span>';}
  function a(t){return '<span style="color:var(--ac)">'+t+'</span>';}
  function y(t){return '<span style="color:var(--me)">'+t+'</span>';}
  function sc(s){return s==='critical'?r('CRITICAL'):s==='high'?o('HIGH'):s==='medium'?y('MEDIUM'):g('LOW');}
  function li(arr){return arr.map(function(x,i){return '<div style="margin:5px 0;padding-left:12px"><b>'+(i+1)+'.</b> '+x+'</div>';}).join('');}
  function row2(k,v){return '<div style="display:flex;gap:10px;padding:4px 0;border-bottom:1px solid var(--bd);font-size:12px"><span style="min-width:120px;color:var(--mu)">'+k+'</span><span>'+v+'</span></div>';}

  function vcard(v) {
    var pkg=(v.affected_packages&&v.affected_packages[0]);
    return b(v.id)+' \u2014 '+v.title+'<br>'+sc(v.severity)+' \u00b7 Risk: '+a(v.risk+'/100')+' \u00b7 CVSS: '+b(v.cvss_score)+' \u00b7 '+b(v.sla)+'<br>'+
      '<span style="color:var(--mu);font-size:11px;">'+(v.affected_hosts||[]).join(', ')+
      (v.kev_listed?' \u00b7 '+r('\u26A1KEV'):'')+(v.exploit_available&&!v.kev_listed?' \u00b7 '+o('PoC'):'')+(pkg?' \u00b7 Fix: '+pkg.name+' \u2192 '+g(pkg.fixed_version):'')+'</span>';
  }

  function filterVulns(vs,P) {
    var res=vs;
    if(P.riskGT!==null)res=res.filter(function(v){return v.risk>P.riskGT;});
    if(P.riskLT!==null)res=res.filter(function(v){return v.risk<P.riskLT;});
    if(P.cvssGT!==null)res=res.filter(function(v){return v.cvss_score>P.cvssGT;});
    if(P.cvssLT!==null)res=res.filter(function(v){return v.cvss_score<P.cvssLT;});
    if(P.sevs.length)  res=res.filter(function(v){return P.sevs.indexOf(v.severity)!==-1;});
    if(P.slaTier)      res=res.filter(function(v){return v.slaClass===P.slaTier;});
    if(P.f.kev)        res=res.filter(function(v){return v.kev_listed;});
    if(P.f.exploit)    res=res.filter(function(v){return v.exploit_available||v.kev_listed;});
    if(P.f.noAuth)     res=res.filter(function(v){return !v.auth_required;});
    if(P.hostFound){var hq=P.hostFound.toLowerCase();res=res.filter(function(v){return(v.affected_hosts||[]).some(function(h){return h.toLowerCase().indexOf(hq)!==-1;});});}
    return res;
  }

  function localAnswer(P) {
    var vs=V();
    if(P.f.greeting) return greetContent();
    if(P.f.thanks)   return 'Happy to help! Ask anything.';
    if(P.f.bye)      return 'Take care! Stay patched.';

    if(P.cveId) {
      var v=null; vs.forEach(function(x){if(x.id.toUpperCase()===P.cveId)v=x;});
      if(!v) return 'I couldn\'t find '+b(P.cveId)+' in this report ('+vs.length+' CVEs loaded).';
      var pkg=v.affected_packages&&v.affected_packages[0],hosts=(v.affected_hosts||[]).join(', ')||'unknown';
      return b(v.id)+' \u2014 '+v.title+'<br><br>'+
        [row2('Severity',  sc(v.severity)),row2('Business Risk',a(v.risk+'/100')),row2('CVSS',b(v.cvss_score)),
         row2('SLA',b(v.sla)),row2('Affected',b(hosts)),row2('KEV',v.kev_listed?r('Yes \u2014 actively exploited'):g('No')),
         row2('PoC',v.exploit_available?o('Available'):g('None')),row2('Auth req.',v.auth_required?g('Yes'):r('No \u2014 unauthenticated')),
         row2('Fix',pkg?b(pkg.name)+' \u2192 '+g(pkg.fixed_version):'See vendor advisory')].join('')+
        (v.description?'<br>'+v.description:'');
    }

    var hasFilter=P.riskGT!==null||P.riskLT!==null||P.cvssGT!==null||P.cvssLT!==null||
                  P.sevs.length||P.slaTier||P.f.kev||P.f.exploit||P.f.noAuth||P.hostFound;
    if(hasFilter) {
      var filtered=filterVulns(vs,P);
      if(!filtered.length) return g('\u2713 No vulnerabilities match that filter ('+vs.length+' total).');
      var cap=P.wantNum&&P.wantNum<9999?Math.min(P.wantNum,filtered.length):Math.min(filtered.length,8);
      return b(filtered.length+' vulnerabilities:')+'<br><br>'+li(filtered.slice(0,cap).map(vcard))+
        (filtered.length>cap?'<br>'+y('+'+(filtered.length-cap)+' more. Say "show all" to see everything.'):'');
    }

    if(P.f.summary){
      var m=M(),kev=vs.filter(function(v){return v.kev_listed;}).length,
          avg=Math.round(vs.reduce(function(a,v){return a+v.risk;},0)/vs.length);
      return b('Report \u2014 '+(m.organization||'Your Org'))+'<br><br>'+
        [row2('Total CVEs',b(vs.length)),row2('Critical',r(vs.filter(function(v){return v.severity==='critical';}).length)),
         row2('High',o(vs.filter(function(v){return v.severity==='high';}).length)),
         row2('KEV',r(kev)),row2('Avg risk',a(avg+'/100'))].join('')+
        '<br>Fix first: '+vs.slice(0,3).map(function(v){return b(v.id);}).join(', ');
    }

    if(P.f.irPlan){
      var urgent=vs.filter(function(v){return v.slaClass==='sla-24';});
      return r('24-HOUR IR PLAN \u2014 '+urgent.length+' urgent CVEs')+'<br><br>'+
        b('Hour 0\u20132: Contain')+'<br><div style="padding-left:12px">Isolate affected hosts \u00b7 Deploy WAF rules \u00b7 Rotate credentials</div><br>'+
        b('Hour 2\u20138: Patch')+'<br><div style="padding-left:12px">'+
        urgent.slice(0,5).map(function(v){var pkg=v.affected_packages&&v.affected_packages[0];return v.id+(pkg?' \u2192 '+g(pkg.fixed_version):'');}).join('<br>')+'</div><br>'+
        b('Hour 8\u201324: Verify')+'<br><div style="padding-left:12px">Re-scan \u00b7 Review logs \u00b7 Update tracker</div>';
    }

    if(P.f.compliance){
      var comp=C();
      if(!comp.length) return g('No compliance failures in this report.');
      return b('Compliance:')+'<br><br>'+comp.map(function(c){
        return (c.status==='FAIL'?r('\u2717 FAIL'):g('\u2713 PASS'))+' \u2014 '+b(c.framework)+' ('+c.control+')<br>'+
          '<span style="color:var(--mu);font-size:11px;">'+(c.failing_vulns||[]).slice(0,4).join(', ')+'</span>';
      }).join('<br><br>');
    }

    return null;
  }

  /* ══════════════════════════════════════════════
     Greeting content
  ══════════════════════════════════════════════ */
  function greetContent() {
    var vs=V(), m=M();
    if(vs.length){
      var kev=vs.filter(function(v){return v.kev_listed;}).length,
          crit=vs.filter(function(v){return v.severity==='critical';}).length;
      return 'Report loaded for '+b(m.organization||'your org')+' \u2014 '+b(vs.length+' vulnerabilities')+'<br>'+
        r(crit+' critical')+' \u00b7 '+o(vs.filter(function(v){return v.severity==='high';}).length+' high')+' \u00b7 '+r(kev+' KEV')+'<br><br>'+
        'Ask me anything \u2014 CVE details, fix steps, IR plans, or describe new infrastructure to generate a report.';
    }
    return 'Hi! I\'m '+b('Zenthra AI')+' by Agilisium Security.<br><br>'+
      'I can answer any security question, analyse your report, give remediation plans, and generate reports from infra descriptions.<br><br>'+
      '<span style="color:var(--mu);font-size:11px;">Powered by OpenRouter \u00b7 Llama 3.3 70B \u00b7 Streaming</span>';
  }

  /* ══════════════════════════════════════════════
     SEND — main entry point
     Aldrin pattern: local fast path first,
     then callAI + streamMsg for everything else
  ══════════════════════════════════════════════ */
  function send(text) {
    text = (text||'').trim();
    if (!text || isBusy) return;

    var ta   = document.getElementById('chat-textarea');
    var sBtn = document.getElementById('chat-send-btn');
    if (ta)   ta.value = '';
    if (sBtn) sBtn.disabled = true;
    isBusy = true;

    appendMsg('user', text);

    var P = parseQuery(text);

    /* Fast local path for structured data queries */
    if (isLocalQuery(P)) {
      var localReply = localAnswer(P);
      if (localReply) {
        showTyping();
        setTimeout(function(){
          hideTyping();
          appendMsg('agent', localReply);
          chatHistory.push({role:'user',    content:text});
          chatHistory.push({role:'assistant',content:localReply});
          if(chatHistory.length>20) chatHistory=chatHistory.slice(-20);
          isBusy = false;
          if(sBtn) sBtn.disabled = false;
          if(ta) ta.focus();
        }, 160);
        return;
      }
    }

    /* AI streaming path (Aldrin pattern) */
    chatHistory.push({role:'user', content:text});
    showTyping();

    /* Build messages: system + recent history */
    var messages = [{ role:'system', content:buildSystemPrompt() }];
    chatHistory.slice(-10).forEach(function(h) {
      messages.push({role:h.role, content:h.content});
    });

    callAI(messages)
    .then(function(res) {
      hideTyping();
      return streamMsg(res);
    })
    .then(function(full) {
      chatHistory.push({role:'assistant', content:full});
      if(chatHistory.length > 20) chatHistory = chatHistory.slice(-20);
      /* if AI returned a JSON report, acknowledge it */
      var count = tryLoadReport(full);
      if (count) {
        appendMsg('agent',
          '<span style="color:var(--lo)">\u2713 Report generated \u2014 ' + count + ' vulnerabilities found. Loading dashboard\u2026</span>'
        );
      }
    })
    .catch(function(err) {
      hideTyping();
      appendMsg('agent', '\u26A0\ufe0f Connection issue: ' + err.message + '. Please try again.');
    })
    .finally(function(){
      isBusy = false;
      if(sBtn) sBtn.disabled = false;
      if(ta) ta.focus();
    });
  }

  /* ══════════════════════════════════════════════
     TOGGLE / INIT / setReport
     Zenthra widget wiring — unchanged structure
  ══════════════════════════════════════════════ */
  function toggle() {
    isOpen = !isOpen;
    var panel = document.getElementById('chat-panel');
    var btn   = document.getElementById('chat-toggle-btn');
    if (!panel) return;
    panel.classList.toggle('open', isOpen);
    if (btn) btn.innerHTML = isOpen ? '&#x2715;' : '&#x1F4AC;';
    var msgs = document.getElementById('chat-messages');
    if (isOpen && msgs && msgs.children.length === 0) {
      setTimeout(function(){ appendMsg('agent', greetContent()); }, 260);
    }
  }

  function setReport(data) {
    report = data;
    chatHistory = [];
    var msgs = document.getElementById('chat-messages');
    if (msgs) msgs.innerHTML = '';
    if (isOpen) setTimeout(function(){ appendMsg('agent', greetContent()); }, 200);
  }

  function init() {
    var tBtn = document.getElementById('chat-toggle-btn');
    var cBtn = document.getElementById('chat-close-btn');
    var sBtn = document.getElementById('chat-send-btn');
    var ta   = document.getElementById('chat-textarea');
    var clr  = document.getElementById('chat-clear-btn');

    if (tBtn) tBtn.onclick = toggle;
    if (cBtn) cBtn.onclick = toggle;
    if (clr)  clr.onclick  = function() {
      var m = document.getElementById('chat-messages');
      if (m) m.innerHTML = '';
      chatHistory = [];
      setTimeout(function(){ appendMsg('agent', greetContent()); }, 100);
    };
    if (sBtn) sBtn.onclick = function() {
      var t = document.getElementById('chat-textarea');
      if (t && t.value.trim()) send(t.value.trim());
    };
    if (ta) {
      ta.addEventListener('keydown', function(e) {
        if (e.key === 'Enter' && !e.shiftKey) {
          e.preventDefault();
          if (ta.value.trim()) send(ta.value.trim());
        }
      });
      /* autoResize — from Aldrin project */
      ta.addEventListener('input', function() {
        ta.style.height = 'auto';
        ta.style.height = Math.min(ta.scrollHeight, 130) + 'px';
      });
    }
    /* Quick chips */
    var chips = document.querySelectorAll('.qchip');
    for (var i = 0; i < chips.length; i++) {
      (function(chip) {
        chip.onclick = function() {
          var msg = chip.getAttribute('data-msg') || chip.textContent;
          if (!isOpen) { toggle(); setTimeout(function(){ send(msg); }, 500); }
          else send(msg);
        };
      })(chips[i]);
    }
  }

  return { init:init, toggle:toggle, send:send, setReport:setReport };

})();
