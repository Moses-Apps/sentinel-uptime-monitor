// No-flash theme init: sets data-theme before first paint. External file (not
// inline) because the default Content-Security-Policy is script-src 'self'.
(function () {
  try {
    var t = localStorage.getItem('moses-theme');
    if (t !== 'light' && t !== 'dark') {
      t = window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    }
    document.documentElement.setAttribute('data-theme', t);
  } catch (e) {}
})();
