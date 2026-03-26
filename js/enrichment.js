/* ═══════════════════════════════════════════════════════
   ZENTHRA — LIVE CVE ENRICHMENT
   Fetches real-time data from:
     1. CISA KEV  — known exploited vulnerabilities
     2. EPSS API  — exploitation probability scores
     3. NVD API v2 — CVSS scores, descriptions, CWE
   
   All three APIs are free and require no sign-up except
   NVD (key optional but strongly recommended).
   24-hour localStorage cache per CVE ID.
═══════════════════════════════════════════════════════ */

var Enrichment = (function () {

  /* ── Read NVD key from config or localStorage ── */
  function getKey() {
    var stored = localStorage.getItem('zenthra_nvd_key');
    if (stored) return stored;
    if (typeof ZENTHRA_CONFIG !== 'undefined' &&
        ZENTHRA_CONFIG.NVD_API_KEY &&
        ZENTHRA_CONFIG.NVD_API_KEY !== 'YOUR_NEW_KEY_HERE' &&
        ZENTHRA_CONFIG.NVD_API_KEY !== 'YOUR_NVD_KEY_HERE') {
      return ZENTHRA_CONFIG.NVD_API_KEY;
    }
    return '';
  }

  /* ── Cache helpers ── */
  var MEM = {};
  var STORE = 'zenthra_nvd_cache';
  var TTL   = ((typeof ZENTHRA_CONFIG !== 'undefined' && ZENTHRA_CONFIG.ENRICH_CACHE_HOURS) || 24) * 3600000;

  function cacheGet(id) {
    if (MEM[id]) return MEM[id];
    try {
      var disk = JSON.parse(localStorage.getItem(STORE) || '{}');
      var entry = disk[id];
      if (entry && (Date.now() - entry.ts) < TTL) { MEM[id] = entry; return entry; }
    } catch(e) {}
    return null;
  }
  function cacheSet(id, data) {
    data.ts = Date.now();
    MEM[id] = data;
    try {
      var disk = JSON.parse(localStorage.getItem(STORE) || '{}');
      // Prune stale entries to keep localStorage lean
      Object.keys(disk).forEach(function(k) {
        if (Date.now() - disk[k].ts > TTL) delete disk[k];
      });
      disk[id] = data;
      localStorage.setItem(STORE, JSON.stringify(disk));
    } catch(e) {}
  }

  /* ══════════════════════════════════════
     STEP 1 — CISA KEV (single bulk fetch)
  ══════════════════════════════════════ */
  var _kevMap  = null;
  var _kevDone = false;

  function fetchKEV(cb) {
    if (_kevDone) { cb(_kevMap || {}); return; }
    fetch('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json')
      .then(function(r) { return r.json(); })
      .then(function(d) {
        _kevMap = {};
        (d.vulnerabilities || []).forEach(function(v) { _kevMap[v.cveID] = true; });
        _kevDone = true;
        cb(_kevMap);
      })
      .catch(function() { _kevDone = true; _kevMap = {}; cb({}); });
  }

  /* ══════════════════════════════════════
     STEP 2 — EPSS batch (up to 30 at once)
  ══════════════════════════════════════ */
  function fetchEPSS(ids, cb) {
    if (!ids.length) { cb({}); return; }
    // Batch into groups of 30
    var batches = [], i = 0;
    while (i < ids.length) { batches.push(ids.slice(i, i + 30)); i += 30; }
    var result = {};
    var done = 0;
    batches.forEach(function(batch) {
      fetch('https://api.first.org/data/v1/epss?cve=' + batch.join(','))
        .then(function(r) { return r.json(); })
        .then(function(d) {
          (d.data || []).forEach(function(item) {
            result[item.cve] = parseFloat(item.epss) || 0;
          });
        })
        .catch(function() {})
        .finally(function() {
          done++;
          if (done === batches.length) cb(result);
        });
    });
  }

  /* ══════════════════════════════════════
     STEP 3 — NVD single CVE lookup
  ══════════════════════════════════════ */
  function fetchNVD(id, cb) {
    var cached = cacheGet(id);
    if (cached && cached.nvd) { cb(cached.nvd); return; }

    var key = getKey();
    var url = 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' + id;
    var opts = key ? { headers: { 'apiKey': key } } : {};

    fetch(url, opts)
      .then(function(r) {
        if (!r.ok) throw new Error(r.status);
        return r.json();
      })
      .then(function(d) {
        var cve = d.vulnerabilities && d.vulnerabilities[0] && d.vulnerabilities[0].cve;
        if (!cve) { cb(null); return; }

        /* Parse CVSS (prefer v3.1 > v3.0 > v2) */
        var score = null, severity = null, vector = null;
        var m = cve.metrics || {};
        if (m.cvssMetricV31 && m.cvssMetricV31[0]) {
          score    = m.cvssMetricV31[0].cvssData.baseScore;
          severity = m.cvssMetricV31[0].cvssData.baseSeverity;
          vector   = m.cvssMetricV31[0].cvssData.vectorString;
        } else if (m.cvssMetricV30 && m.cvssMetricV30[0]) {
          score    = m.cvssMetricV30[0].cvssData.baseScore;
          severity = m.cvssMetricV30[0].cvssData.baseSeverity;
          vector   = m.cvssMetricV30[0].cvssData.vectorString;
        } else if (m.cvssMetricV2 && m.cvssMetricV2[0]) {
          score    = m.cvssMetricV2[0].cvssData.baseScore;
          severity = m.cvssMetricV2[0].cvssData.baseSeverity;
          vector   = m.cvssMetricV2[0].cvssData.vectorString;
        }

        /* Parse attack vector + auth from CVSS vector string */
        var av = 'network', auth = false;
        if (vector) {
          if (/AV:L/.test(vector))              av   = 'local';
          if (/AV:P/.test(vector))              av   = 'physical';
          if (/AV:A/.test(vector))              av   = 'adjacent';
          if (/[/:]PR:N/.test(vector))          auth = false;
          if (/[/:]PR:[LH]/.test(vector))       auth = true;
          if (/Au:N/.test(vector))              auth = false;
          if (/Au:[SM]/.test(vector))           auth = true;
        }

        /* English description */
        var desc = '';
        var en = (cve.descriptions || []).filter(function(x){ return x.lang === 'en'; });
        if (en.length) desc = en[0].value;

        /* CWE */
        var cwes = (cve.weaknesses || []).map(function(w) {
          return w.description && w.description[0] && w.description[0].value;
        }).filter(Boolean);

        var result = {
          cvss_score:    score,
          severity:      severity ? severity.toLowerCase() : null,
          cvss_vector:   vector,
          description:   desc,
          attack_vector: av,
          auth_required: auth,
          cwes:          cwes,
          published:     cve.published
        };
        cb(result);
      })
      .catch(function() { cb(null); });
  }

  /* Merge NVD data into vuln — only fill missing fields */
  function applyNVD(v, nvd) {
    if (!nvd) return;
    if (!v.cvss_score  && nvd.cvss_score)                          v.cvss_score    = nvd.cvss_score;
    if (!v.severity    && nvd.severity)                             v.severity      = nvd.severity;
    if (!v.description && nvd.description)                          v.description   = nvd.description;
    if (!v.attack_vector && nvd.attack_vector)                      v.attack_vector = nvd.attack_vector;
    if (v.auth_required === undefined && nvd.auth_required !== undefined) v.auth_required = nvd.auth_required;
    if (!v.cwes && nvd.cwes && nvd.cwes.length)                     v.cwes          = nvd.cwes;
    if (!v.published && nvd.published)                              v.published     = nvd.published;
  }

  /* ══════════════════════════════════════
     MAIN ENTRY — enrich full report
     Calls onProgress(done, total, message)
     Calls onComplete(vulns) when finished
  ══════════════════════════════════════ */
  function enrichReport(vulns, onProgress, onComplete) {
    if (!vulns || !vulns.length) { onComplete(vulns); return; }

    var total  = vulns.length;
    var ids    = vulns.map(function(v){ return v.id; });
    var key    = getKey();
    var delay  = key ? 600 : 6100; // NVD rate limits: 50/30s with key, ~5/30s without

    onProgress(0, total, 'Fetching CISA KEV list…');

    fetchKEV(function(kev) {
      // Apply KEV immediately
      vulns.forEach(function(v) { if (kev[v.id]) v.kev_listed = true; });
      var kevCount = Object.keys(kev).length;
      onProgress(0, total, 'KEV list loaded (' + kevCount + ' entries). Fetching EPSS scores…');

      fetchEPSS(ids, function(epss) {
        // Apply EPSS immediately
        vulns.forEach(function(v) {
          if (epss[v.id] !== undefined) v.epss_score = epss[v.id];
        });
        onProgress(0, total, 'EPSS scores loaded. Fetching NVD details' + (key ? ' (API key active — fast mode)' : ' (no key — this may take a few minutes)') + '…');

        // NVD: one at a time with rate-limit delay
        var idx = 0;
        function nextNVD() {
          if (idx >= vulns.length) {
            onComplete(vulns);
            return;
          }
          var v = vulns[idx];
          idx++;
          onProgress(idx, total, 'NVD: enriching ' + v.id + ' (' + idx + '/' + total + ')…');

          // Check cache first — no network call needed
          var cached = cacheGet(v.id);
          if (cached && cached.nvd) {
            applyNVD(v, cached.nvd);
            setTimeout(nextNVD, 10); // cached = no delay needed
            return;
          }

          fetchNVD(v.id, function(nvd) {
            applyNVD(v, nvd);
            if (nvd) {
              var entry = cacheGet(v.id) || {};
              entry.nvd = nvd;
              cacheSet(v.id, entry);
            }
            setTimeout(nextNVD, delay);
          });
        }
        nextNVD();
      });
    });
  }

  /* ── Utilities ── */
  function clearCache() {
    MEM = {};
    localStorage.removeItem(STORE);
  }

  function saveKey(key) {
    localStorage.setItem('zenthra_nvd_key', key);
  }

  function checkOnline(cb) {
    fetch('https://api.first.org/data/v1/epss?cve=CVE-2021-44228')
      .then(function(r){ cb(r.ok); })
      .catch(function(){ cb(false); });
  }

  return {
    enrichReport: enrichReport,
    clearCache:   clearCache,
    saveKey:      saveKey,
    checkOnline:  checkOnline,
    getKey:       getKey
  };
})();
