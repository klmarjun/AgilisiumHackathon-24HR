/* ═══════════════════════════════════════════════════════════════
   ZENTHRA — API CONFIGURATION EXAMPLE
   
   Copy this file to config.js and fill in your real keys.
   config.js is gitignored and should never be committed.
═══════════════════════════════════════════════════════════════ */
var ZENTHRA_CONFIG = {

  /* OpenRouter — powers the AI chatbot
     Get free key at: https://openrouter.ai/keys */
  OPENROUTER_API_KEY: 'YOUR_OPENROUTER_KEY_HERE',

  /* Groq — powers the NL report generation agent
     Get free key at: https://console.groq.com */
  GROQ_API_KEY: 'YOUR_GROQ_KEY_HERE',

  /* NVD — optional, speeds up CVE enrichment
     Get free key at: https://nvd.nist.gov/developers/request-an-api-key */
  NVD_API_KEY: 'YOUR_NVD_KEY_HERE',

  /* Settings */
  ENRICH_ON_UPLOAD:  true,
  ENRICH_CACHE_HOURS: 24
};
