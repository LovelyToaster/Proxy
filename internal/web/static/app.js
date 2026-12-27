// 主题管理
let currentTheme = 'auto';

function setTheme(mode) {
  currentTheme = mode;
  try { localStorage.setItem('proxy_theme', mode); } catch { /* 仅本页生效 */ }
  applyTheme();
}

function applyTheme() {
  const root = document.documentElement;
  const isDarkSystem = window.matchMedia('(prefers-color-scheme: dark)').matches;
  const lightBtn = document.getElementById('btn-theme-light');
  const darkBtn = document.getElementById('btn-theme-dark');
  const autoBtn = document.getElementById('btn-theme-auto');

  [lightBtn, darkBtn, autoBtn].forEach(b => {
    if (b) b.classList.remove('active');
  });

  if (currentTheme === 'dark' || (currentTheme === 'auto' && isDarkSystem)) {
    root.classList.remove('light');
    root.classList.add('dark');
  } else {
    root.classList.remove('dark');
    root.classList.add('light');
  }

  if (currentTheme === 'light' && lightBtn) lightBtn.classList.add('active');
  else if (currentTheme === 'dark' && darkBtn) darkBtn.classList.add('active');
  else if (currentTheme === 'auto' && autoBtn) autoBtn.classList.add('active');

  if (hasLoadedOnce && lastOverviewData && lastOverviewData.dns_stats) {
    renderDNSPieChart(lastOverviewData.dns_stats, true);
  }
}

window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
  if (currentTheme === 'auto') applyTheme();
});

// 侧边栏展开与收起
let sidebarOpen = false;
function toggleSidebar(forceState) {
  const sidebar = document.getElementById('sidebar');
  const overlay = document.getElementById('sidebar-overlay');
  const isMobile = window.innerWidth <= 768;

  if (typeof forceState === 'boolean') {
    sidebarOpen = forceState;
  } else {
    sidebarOpen = !sidebarOpen;
  }

  if (isMobile) {
    if (sidebarOpen) {
      sidebar.classList.add('open');
      overlay.classList.add('active');
    } else {
      sidebar.classList.remove('open');
      overlay.classList.remove('active');
    }
  } else {
    if (sidebar.classList.contains('hidden')) {
      sidebar.classList.remove('hidden');
    } else {
      sidebar.classList.add('hidden');
    }
  }
}

// 标签页切换
const pageTitles = { overview: '系统总览', stats: '统计', performance: '性能', logs: '实时日志' };
let logView;
let currentTab = 'overview';

function tabFromHash(hash) {
  const tab = hash.slice(1);
  if (tab === 'errors') return 'stats';
  return Object.hasOwn(pageTitles, tab) ? tab : 'overview';
}

function switchTab(tab) {
  window.location.hash = tab;
}

function showTab(tab) {
  cancelPageRequests();
  logView?.stopLogStream();
  currentTab = tab;
  for (const key of Object.keys(pageTitles)) {
    document.getElementById('view-' + key).classList.toggle('hidden', key !== tab);
    const button = document.getElementById('nav-' + key);
    button.classList.toggle('active', key === tab);
    if (key === tab) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
  }
  document.getElementById('page-title').innerText = pageTitles[tab];
  refreshPage();
  if (window.innerWidth <= 768) toggleSidebar(false);
}

function cancelPageRequests() {
  overviewController?.abort();
  overviewController = null;
  overviewInFlight = false;
  diagnosticController?.abort();
  diagnosticController = null;
  statsActHover = null;
  statsErrHover = null;
  perfHover.cpu = null;
  perfHover.rss = null;
  if (currentTab === 'performance') performanceGap = true;
}

function refreshPage(force = false) {
  if (document.hidden) return;
  if (currentTab === 'overview') return fetchOverviewData(force);
  if (currentTab === 'logs') {
    if (logView) return logView.openLogs(force);
    return import('./logs.js').then(view => {
      logView = view;
      if (currentTab === 'logs' && !document.hidden) view.openLogs(false);
    }).catch(() => {
      if (currentTab === 'logs') alert('日志模块加载失败，请刷新后重试');
    });
  }
  return fetchDiagnostic(currentTab, force);
}

function formatDuration(str) {
  if (!str) return '0秒';
  if (str.includes('秒') || str.includes('分') || str.includes('小时')) return str;
  return str.replace(/h/g, '小时').replace(/m/g, '分').replace(/s/g, '秒');
}
