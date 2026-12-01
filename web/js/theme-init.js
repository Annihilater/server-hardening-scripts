(function () {
  var validThemes = { bastion: true, rootforge: true, kestrel: true };
  var validModes = { light: true, dark: true, system: true };
  try {
    var savedTheme = localStorage.getItem('bastion_theme');
    var theme = validThemes[savedTheme] ? savedTheme : 'bastion';
    var savedMode = localStorage.getItem('bastion_mode');
    var modePref = validModes[savedMode] ? savedMode : 'system';
    var effMode = modePref;
    if (modePref === 'system') {
      effMode = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    }
    document.documentElement.setAttribute('data-theme', theme);
    document.documentElement.setAttribute('data-mode', effMode);
  } catch (e) {
    document.documentElement.setAttribute('data-theme', 'bastion');
    document.documentElement.setAttribute('data-mode', 'dark');
  }
})();
