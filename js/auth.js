/* ═══════════════════════════════════
   ZENTHRA — AUTH SYSTEM
   Uses localStorage (works on file://)
   Cookies fail on file:// protocol
═══════════════════════════════════ */

var Auth = (function() {
  var USERS_KEY   = 'zenthra_users';
  var SESSION_KEY = 'zenthra_session';

  function getUsers() {
    try { return JSON.parse(localStorage.getItem(USERS_KEY)) || {}; }
    catch(e) { return {}; }
  }
  function saveUsers(u) {
    localStorage.setItem(USERS_KEY, JSON.stringify(u));
  }
  function getSession() {
    try {
      var raw = localStorage.getItem(SESSION_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch(e) { return null; }
  }
  function saveSession(s) {
    localStorage.setItem(SESSION_KEY, JSON.stringify(s));
  }
  function logout() {
    localStorage.removeItem(SESSION_KEY);
  }

  function hashPassword(password) {
    return crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(password + 'zenthra_2024')
    ).then(function(buf) {
      return Array.from(new Uint8Array(buf))
        .map(function(b) { return b.toString(16).padStart(2,'0'); })
        .join('');
    });
  }

  function register(name, email, password) {
    if (!name || !name.trim()) return Promise.reject(new Error('Name is required'));
    if (!email || !email.trim()) return Promise.reject(new Error('Email is required'));
    if (!password || password.length < 6) return Promise.reject(new Error('Password must be at least 6 characters'));
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return Promise.reject(new Error('Invalid email address'));

    var users = getUsers();
    var key = email.toLowerCase().trim();
    if (users[key]) return Promise.reject(new Error('Account already exists with this email'));

    return hashPassword(password).then(function(hash) {
      var parts = name.trim().split(' ');
      var user = {
        id: 'usr_' + Date.now(),
        name: name.trim(),
        email: key,
        passwordHash: hash,
        createdAt: new Date().toISOString(),
        initials: parts.map(function(p){ return p[0]; }).join('').toUpperCase().slice(0,2)
      };
      users[key] = user;
      saveUsers(users);
      return user;
    });
  }

  function login(email, password) {
    if (!email || !email.trim()) return Promise.reject(new Error('Email is required'));
    if (!password) return Promise.reject(new Error('Password is required'));

    var users = getUsers();
    var key = email.toLowerCase().trim();
    var user = users[key];
    if (!user) return Promise.reject(new Error('No account found with this email'));

    return hashPassword(password).then(function(hash) {
      if (hash !== user.passwordHash) throw new Error('Incorrect password');
      var session = { userId: user.id, email: user.email, name: user.name, initials: user.initials };
      saveSession(session);
      return user;
    });
  }

  function rootPath(p) {
    var loc = window.location.pathname;
    var inPages = loc.indexOf('/pages/') !== -1 || loc.indexOf('\\pages\\') !== -1;
    return inPages ? '../' + p : p;
  }

  function requireAuth() {
    var s = getSession();
    if (!s) { window.location.href = rootPath('index.html'); return null; }
    return s;
  }

  function redirectIfLoggedIn() {
    var s = getSession();
    if (s) window.location.href = rootPath('pages/dashboard.html');
  }

  return { register: register, login: login, logout: logout, getSession: getSession, requireAuth: requireAuth, redirectIfLoggedIn: redirectIfLoggedIn };
})();
