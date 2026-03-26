/* ═══════════════════════════════════════════════════════
   ZENTHRA — ALARM SYSTEM
   Centered modal overlay (not bottom-right banner)
   3 actions: Close · Snooze · Acknowledge
   Bell badge in header. No chatbot overlap.
═══════════════════════════════════════════════════════ */
var ZenAlarm = (function () {
  var SNOOZED_KEY  = 'zenthra_snoozed';
  var alarmHistory = [];
  var checkInterval = null;

  /* ── helpers ── */
  function sevColor(s) { return s==='critical'?'var(--cr)':s==='high'?'var(--hi)':'var(--me)'; }
  function getSnoozed() { try{return JSON.parse(localStorage.getItem(SNOOZED_KEY))||{};}catch(e){return {};} }
  function snooze(id,min){ var s=getSnoozed(); s[id]=Date.now()+min*60000; localStorage.setItem(SNOOZED_KEY,JSON.stringify(s)); }
  function isSnoozed(id){ var s=getSnoozed(); return !!(s[id]&&s[id]>Date.now()); }

  /* ── badge ── */
  function updateBadge() {
    var badge = document.getElementById('alarm-badge');
    var count = alarmHistory.filter(function(a){ return !a.dismissed && !isSnoozed(a.id); }).length;
    if (badge) { badge.textContent = count; badge.style.display = count > 0 ? 'flex' : 'none'; }
  }

  /* ══════════════════════════════
     CENTERED MODAL
  ══════════════════════════════ */
  function buildModal() {
    var active = alarmHistory.filter(function(a){ return !a.dismissed && !isSnoozed(a.id); });

    /* ── backdrop ── */
    var bd = document.createElement('div');
    bd.id = 'alarm-modal-bd';
    bd.style.cssText = [
      'position:fixed;inset:0;background:rgba(0,0,0,.72);',
      'backdrop-filter:blur(6px);-webkit-backdrop-filter:blur(6px);',
      'z-index:900;display:flex;align-items:center;justify-content:center;',
      'animation:alarmFadeIn .2s ease;'
    ].join('');
    bd.addEventListener('click', function(e){ if (e.target === bd) closeModal(); });

    /* ── modal box ── */
    var box = document.createElement('div');
    box.style.cssText = [
      'background:var(--s1);border:1.5px solid var(--bd2);border-radius:18px;',
      'width:92%;max-width:520px;max-height:80vh;display:flex;flex-direction:column;',
      'box-shadow:0 24px 80px rgba(0,0,0,.6);overflow:hidden;',
      'animation:alarmPopIn .28s cubic-bezier(.34,1.56,.64,1);',
      'font-family:"IBM Plex Mono",monospace;'
    ].join('');

    /* header */
    var hdr = document.createElement('div');
    hdr.style.cssText = 'display:flex;align-items:center;justify-content:space-between;padding:18px 22px;border-bottom:1px solid var(--bd);background:var(--s2);flex-shrink:0;';
    hdr.innerHTML =
      '<div style="display:flex;align-items:center;gap:10px;">' +
        '<span style="font-size:22px;">&#x1F514;</span>' +
        '<div>' +
          '<div style="font-family:Syne,sans-serif;font-size:15px;font-weight:700;color:var(--tx)">Security Alarms</div>' +
          '<div style="font-size:11px;color:var(--mu);margin-top:1px;">' + active.length + ' active alarm' + (active.length !== 1 ? 's' : '') + '</div>' +
        '</div>' +
      '</div>' +
      '<button onclick="ZenAlarm.closeModal()" style="background:transparent;border:1px solid var(--bd);border-radius:7px;color:var(--mu);width:30px;height:30px;cursor:pointer;font-size:14px;display:flex;align-items:center;justify-content:center;transition:all .15s;" onmouseover="this.style.color=\'var(--tx)\'" onmouseout="this.style.color=\'var(--mu)\'">&#x2715;</button>';

    /* body */
    var body = document.createElement('div');
    body.style.cssText = 'overflow-y:auto;flex:1;padding:16px 20px;';

    if (active.length === 0) {
      body.innerHTML = '<div style="text-align:center;padding:48px 20px;color:var(--mu);"><div style="font-size:36px;margin-bottom:14px;">&#x2713;</div><div style="font-family:Syne,sans-serif;font-size:14px;font-weight:600;margin-bottom:6px;">All clear</div><div style="font-size:12px;">No active alarms right now.</div></div>';
    } else {
      body.innerHTML = active.map(function(a) {
        var sc = sevColor(a.severity);
        return '<div id="alarm-item-' + a.id.replace(/[^a-z0-9]/gi,'_') + '" style="border:1px solid var(--bd);border-left:3px solid ' + sc + ';border-radius:10px;padding:14px 16px;margin-bottom:10px;transition:opacity .2s;">' +
          '<div style="display:flex;align-items:center;gap:8px;margin-bottom:6px;">' +
            '<span style="font-size:15px;">' + a.icon + '</span>' +
            '<div style="font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.07em;color:' + sc + ';">' + a.type + '</div>' +
            '<div style="margin-left:auto;font-size:11px;color:var(--mu);">CVE: <strong style="color:var(--tx)">' + a.cveId + '</strong></div>' +
          '</div>' +
          '<div style="font-size:12px;color:var(--tx);line-height:1.65;margin-bottom:8px;">' + a.message + '</div>' +
          '<div style="font-size:11px;color:var(--mu);margin-bottom:12px;">Host: <strong style="color:var(--tx2)">' + a.host + '</strong> &nbsp;·&nbsp; SLA: <strong style="color:' + sc + '">' + a.sla + '</strong></div>' +
          '<div style="display:flex;gap:8px;">' +
            '<button onclick="ZenAlarm.closeAlarm(\'' + a.id + '\')" style="flex:1;font-family:inherit;font-size:11px;padding:7px 10px;border-radius:7px;border:1px solid var(--bd);background:transparent;color:var(--mu);cursor:pointer;transition:all .15s;" onmouseover="this.style.color=\'var(--cr)\';this.style.borderColor=\'var(--cr)\'" onmouseout="this.style.color=\'var(--mu)\';this.style.borderColor=\'var(--bd)\'">&#x2715; Close</button>' +
            '<button onclick="ZenAlarm.snoozeAlarm(\'' + a.id + '\',60)" style="flex:1;font-family:inherit;font-size:11px;padding:7px 10px;border-radius:7px;border:1px solid rgba(245,197,24,.3);background:rgba(245,197,24,.06);color:var(--me);cursor:pointer;transition:all .15s;" onmouseover="this.style.background=\'rgba(245,197,24,.12)\'" onmouseout="this.style.background=\'rgba(245,197,24,.06)\'">&#x23F1; Snooze 1h</button>' +
            '<button onclick="ZenAlarm.acknowledge(\'' + a.id + '\')" style="flex:1;font-family:inherit;font-size:11px;padding:7px 10px;border-radius:7px;border:1px solid rgba(34,211,161,.3);background:rgba(34,211,161,.07);color:var(--lo);cursor:pointer;transition:all .15s;" onmouseover="this.style.background=\'rgba(34,211,161,.14)\'" onmouseout="this.style.background=\'rgba(34,211,161,.07)\'">&#x2713; Acknowledge</button>' +
          '</div>' +
        '</div>';
      }).join('');
    }

    /* footer */
    var ftr = document.createElement('div');
    ftr.style.cssText = 'padding:14px 20px;border-top:1px solid var(--bd);background:var(--s2);display:flex;justify-content:space-between;align-items:center;flex-shrink:0;';
    ftr.innerHTML =
      '<span style="font-size:11px;color:var(--mu);">Zenthra · Agilisium Security</span>' +
      '<div style="display:flex;gap:8px;">' +
        '<button onclick="ZenAlarm.snoozeAll()" style="font-family:inherit;font-size:10px;padding:5px 12px;border-radius:6px;border:1px solid var(--bd);background:transparent;color:var(--mu);cursor:pointer;">Snooze all 1h</button>' +
        '<button onclick="ZenAlarm.acknowledgeAll()" style="font-family:inherit;font-size:10px;padding:5px 12px;border-radius:6px;border:1px solid rgba(34,211,161,.3);background:rgba(34,211,161,.07);color:var(--lo);cursor:pointer;">Acknowledge all</button>' +
      '</div>';

    box.appendChild(hdr);
    box.appendChild(body);
    box.appendChild(ftr);
    bd.appendChild(box);

    /* inject animation keyframes once */
    if (!document.getElementById('alarm-anim-style')) {
      var sty = document.createElement('style');
      sty.id = 'alarm-anim-style';
      sty.textContent = '@keyframes alarmFadeIn{from{opacity:0}to{opacity:1}}@keyframes alarmPopIn{from{transform:scale(.85);opacity:0}to{transform:scale(1);opacity:1}}';
      document.head.appendChild(sty);
    }

    return bd;
  }

  function showAlarmCentre() {
    var existing = document.getElementById('alarm-modal-bd');
    if (existing) { closeModal(); return; }
    document.body.appendChild(buildModal());
  }

  function closeModal() {
    var bd = document.getElementById('alarm-modal-bd');
    if (bd) bd.remove();
  }

  /* ── alarm actions ── */
  function closeAlarm(id) {
    alarmHistory.forEach(function(a){ if (a.id === id) a.dismissed = true; });
    var el = document.getElementById('alarm-item-' + id.replace(/[^a-z0-9]/gi,'_'));
    if (el) { el.style.opacity = '0'; setTimeout(function(){ if(el.parentNode) el.remove(); updateModalBody(); }, 220); }
    updateBadge();
  }

  function acknowledge(id) {
    alarmHistory.forEach(function(a){ if (a.id === id) { a.dismissed = true; a.acked = true; } });
    var el = document.getElementById('alarm-item-' + id.replace(/[^a-z0-9]/gi,'_'));
    if (el) { el.style.opacity = '0'; setTimeout(function(){ if(el.parentNode) el.remove(); updateModalBody(); }, 220); }
    updateBadge();
    if (typeof Dashboard !== 'undefined' && Dashboard.toast) Dashboard.toast('Alarm acknowledged');
  }

  function snoozeAlarm(id, min) {
    snooze(id, min);
    alarmHistory.forEach(function(a){ if (a.id === id) a.dismissed = true; });
    var el = document.getElementById('alarm-item-' + id.replace(/[^a-z0-9]/gi,'_'));
    if (el) { el.style.opacity = '0'; setTimeout(function(){ if(el.parentNode) el.remove(); updateModalBody(); }, 220); }
    updateBadge();
    if (typeof Dashboard !== 'undefined' && Dashboard.toast) Dashboard.toast('Alarm snoozed for ' + min + ' minutes');
  }

  function acknowledgeAll() {
    alarmHistory.forEach(function(a){ a.dismissed = true; a.acked = true; });
    updateBadge();
    closeModal();
    if (typeof Dashboard !== 'undefined' && Dashboard.toast) Dashboard.toast('All alarms acknowledged');
  }

  function snoozeAll() {
    var until = Date.now() + 3600000;
    var s = getSnoozed();
    alarmHistory.forEach(function(a){ s[a.id] = until; });
    localStorage.setItem(SNOOZED_KEY, JSON.stringify(s));
    updateBadge();
    closeModal();
    if (typeof Dashboard !== 'undefined' && Dashboard.toast) Dashboard.toast('All alarms snoozed for 1 hour');
  }

  function dismiss(id) { closeAlarm(id); }
  function dismissAll() { acknowledgeAll(); }

  /* refresh modal body count after individual action */
  function updateModalBody() {
    var bd = document.getElementById('alarm-modal-bd');
    if (!bd) return;
    var active = alarmHistory.filter(function(a){ return !a.dismissed && !isSnoozed(a.id); }).length;
    var countEl = bd.querySelector('[data-alarm-count]');
    if (countEl) countEl.textContent = active + ' active alarm' + (active !== 1 ? 's' : '');
    if (active === 0) {
      var bodyEl = bd.querySelector('[data-alarm-body]');
      if (bodyEl) bodyEl.innerHTML = '<div style="text-align:center;padding:48px 20px;color:var(--mu);"><div style="font-size:36px;margin-bottom:14px;">&#x2713;</div><div style="font-family:Syne,sans-serif;font-size:14px;font-weight:600;">All clear</div></div>';
    }
  }

  /* ── generate alarms from report ── */
  function generateAlarms(vulns) {
    var out = [];
    vulns.forEach(function(v) {
      var host = (v.affected_hosts || ['unknown'])[0];
      if (v.kev_listed && !isSnoozed(v.id+'_kev'))
        out.push({ id:v.id+'_kev', cveId:v.id, type:'CRITICAL ALARM', icon:'&#x1F6A8;', severity:'critical',
          host:host, sla:v.sla, priority:100, dismissed:false,
          message:'<strong>' + v.id + '</strong> — ' + v.title.slice(0,80) + ' is <strong>actively exploited in the wild</strong> (CISA KEV). Immediate action required.' });
      if (v.severity==='critical' && !v.auth_required && v.attack_vector==='network' && !isSnoozed(v.id+'_noauth'))
        out.push({ id:v.id+'_noauth', cveId:v.id, type:'NO-AUTH RCE ALERT', icon:'&#x26A1;', severity:'critical',
          host:host, sla:v.sla, priority:95, dismissed:false,
          message:'<strong>' + v.id + '</strong> — ' + v.title.slice(0,80) + ' requires <strong>zero credentials</strong>. Deploy WAF rule immediately.' });
      if (v.risk >= 85 && v.severity !== 'critical' && !isSnoozed(v.id+'_risk'))
        out.push({ id:v.id+'_risk', cveId:v.id, type:'HIGH RISK ALERT', icon:'&#x26A0;&#xFE0F;', severity:'high',
          host:host, sla:v.sla, priority:80, dismissed:false,
          message:'<strong>' + v.id + '</strong> — ' + v.title.slice(0,80) + ' scored <strong>' + v.risk + '/100</strong> business risk. Assign immediately.' });
    });
    out.sort(function(a,b){ return b.priority - a.priority; });
    return out;
  }

  function start(processedReport) {
    if (!processedReport || !processedReport.vulns) return;
    if (checkInterval) clearInterval(checkInterval);
    if ('Notification' in window && Notification.permission === 'default') Notification.requestPermission();

    function check() {
      alarmHistory = generateAlarms(processedReport.vulns);
      updateBadge();
      /* Auto-show modal for critical alarms (first time only) */
      var criticals = alarmHistory.filter(function(a){ return a.severity==='critical' && !a.dismissed && !isSnoozed(a.id); });
      if (criticals.length > 0 && !document.getElementById('alarm-modal-bd')) {
        setTimeout(showAlarmCentre, 1600);
      }
    }
    setTimeout(check, 1400);
    checkInterval = setInterval(check, 5 * 60 * 1000);
  }

  function stop() { if (checkInterval) clearInterval(checkInterval); }

  return {
    start: start, stop: stop,
    closeAlarm: closeAlarm, dismiss: dismiss,
    acknowledge: acknowledge, acknowledgeAll: acknowledgeAll,
    snoozeAlarm: snoozeAlarm, snoozeAll: snoozeAll,
    dismissAll: dismissAll,
    showAlarmCentre: showAlarmCentre, closeModal: closeModal,
    updateBadge: updateBadge
  };
})();
