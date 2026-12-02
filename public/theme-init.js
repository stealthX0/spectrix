// Applies the saved (or system) colour theme before the app renders, so a light-theme user never sees a dark flash.
// A separate file because the Content-Security-Policy allows only same-origin scripts (no inline script). See src/lib/theme.ts.
(function () {
  var t = null;
  try { t = window.localStorage.getItem('spectrix.theme'); } catch (e) { /* storage blocked: fall back to the system */ }
  if (t !== 'light' && t !== 'dark') t = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', t);
  var m = document.querySelector('meta[name="color-scheme"]');
  if (m) m.setAttribute('content', t);
})();
