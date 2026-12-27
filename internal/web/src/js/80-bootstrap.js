function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

// 终端内部滚动监听与页面生命周期管理
document.addEventListener('DOMContentLoaded', () => {
  const click = (selector, handler) => document.querySelector(selector).addEventListener('click', handler);
  click('#sidebar-overlay', () => toggleSidebar(false));
  click('.menu-toggle-btn', () => toggleSidebar());
  for (const tab of Object.keys(pageTitles)) click('#nav-' + tab, () => switchTab(tab));
  for (const theme of ['light', 'dark', 'auto']) click('#btn-theme-' + theme, () => setTheme(theme));
  click('#refreshPage', () => refreshPage(true));
  click('#flushDNS', flushDNS);
  click('#reload-button', reloadConfig);
  bindChartControls();

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      cancelPageRequests();
      logView?.stopLogStream();
    } else {
      refreshPage();
    }
  });
  window.addEventListener('hashchange', () => showTab(tabFromHash(window.location.hash)));

  // 恢复保存的主题
  const saved = localStorage.getItem('proxy_theme');
  if (saved) currentTheme = saved;
  applyTheme();

  showTab(tabFromHash(window.location.hash));
  setInterval(() => {
    if (currentTab !== 'logs') refreshPage();
  }, 2000);
});
