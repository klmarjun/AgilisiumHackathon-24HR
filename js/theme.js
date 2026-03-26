/* ═══════════════════════════════════
   ZENTHRA — THEME MANAGER
═══════════════════════════════════ */

const ThemeManager = (() => {
  const KEY = 'zenthra_theme';
  const THEMES = [
    { id: 'cyber',   icon: '⚡', label: 'Cyber' },
    { id: 'dracula', icon: '🧛', label: 'Dracula' },
    { id: 'light',   icon: '☀', label: 'Light' },
  ];

  function get() {
    return localStorage.getItem(KEY) || 'cyber';
  }

  function set(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem(KEY, theme);
    // Update active state on all switcher buttons
    document.querySelectorAll('.theme-btn').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.theme === theme);
    });
  }

  function init() {
    set(get());
    // Wire up any .theme-btn elements already in the DOM
    document.querySelectorAll('.theme-btn').forEach(btn => {
      btn.addEventListener('click', () => set(btn.dataset.theme));
    });
  }

  function renderSwitcher(container) {
    container.innerHTML = THEMES.map(t => `
      <button class="theme-btn${get() === t.id ? ' active' : ''}" data-theme="${t.id}" title="${t.label}">${t.icon}</button>
    `).join('');
    container.querySelectorAll('.theme-btn').forEach(btn => {
      btn.addEventListener('click', () => set(btn.dataset.theme));
    });
  }

  return { init, set, get, renderSwitcher, THEMES };
})();

// Auto-init
document.addEventListener('DOMContentLoaded', () => ThemeManager.init());
