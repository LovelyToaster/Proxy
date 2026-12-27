// 日志处理
let logs = [];
let maxLogs = 1000;
let lastLogID = 0;
let autoScroll = true;
let streamActive = true;
let eventSource = null;
let pollTimer = null;
let logPollController = null;
let streamMode = 'idle'; // 'idle' | 'sse' | 'polling'
let pendingRenderLogs = [];
let logFlushScheduled = false;

function stopPollLogs() {
  if (pollTimer !== null) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
}

function schedulePollLogs(delayMs) {
  stopPollLogs();
  pollTimer = setTimeout(pollLogs, delayMs);
}

export function stopLogStream() {
  streamMode = 'idle';
  stopPollLogs();
  logPollController?.abort();
  logPollController = null;
  if (eventSource) {
    eventSource.close();
    eventSource = null;
  }

}

function initLogStream() {
  stopLogStream();
  if (window.EventSource) {
    streamMode = 'sse';
    const source = new EventSource('/api/logs/events?after=' + lastLogID);
    eventSource = source;
    eventSource.onopen = function () {
      if (source !== eventSource) return;
      streamMode = 'sse';
      stopPollLogs();
      logPollController?.abort();
      logPollController = null;
    };
    eventSource.onmessage = function (event) {
      if (source !== eventSource || !streamActive) return;
      try {
        const entry = JSON.parse(event.data);
        appendLogEntry(entry);
      } catch (e) {
        // 心跳或格式化问题
      }
    };
    eventSource.onerror = function () {
      if (source !== eventSource) return;
      if (streamMode !== 'polling') {
        streamMode = 'polling';
        schedulePollLogs(2000);
      }
    };
  } else {
    streamMode = 'polling';
    pollLogs();
  }
}

async function pollLogs() {
  pollTimer = null;
  if (streamMode !== 'polling') return;
  if (!streamActive) {
    schedulePollLogs(1000);
    return;
  }
  const controller = new AbortController();
  logPollController = controller;
  try {
    const res = await fetch(`/api/logs?after=${lastLogID}`, { signal: controller.signal });
    if (res.ok) {
      const snapshot = await res.json();
      if (controller !== logPollController) return;
      if (snapshot.entries && snapshot.entries.length > 0) {
        snapshot.entries.forEach(entry => appendLogEntry(entry));
      }
      if (snapshot.next) {
        lastLogID = snapshot.next;
      }
    }
  } catch (e) {}
  if (controller !== logPollController) return;
  logPollController = null;
  if (streamMode === 'polling') {
    schedulePollLogs(1000);
  }
}

const LOG_LEVELS = {
  debug: { level: '调试', cls: 'debug', rank: 0 },
  info: { level: '信息', cls: 'info', rank: 1 },
  warn: { level: '警告', cls: 'warn', rank: 2 },
  error: { level: '错误', cls: 'error', rank: 3 }
};

let currentLogLevelStatus = { configured: 'info', current: 'info', temporary: false };

async function fetchLogLevel() {
  try {
    const res = await fetch('/api/logs/level');
    if (!res.ok) return;
    const status = await res.json();
    renderLogLevelStatus(status);
  } catch (e) {
    // 忽略临时网络错误
  }
}

function renderLogLevelStatus(status) {
  if (!status) return;
  currentLogLevelStatus = status;

  const select = document.getElementById('log-runtime-level');
  const resetBtn = document.getElementById('btn-reset-log-level');

  if (select && status.current) {
    select.value = status.current;
  }
  if (resetBtn) {
    resetBtn.classList.toggle('hidden', !status.temporary);
    resetBtn.title = status.configured
      ? `恢复配置文件中的默认日志级别 (${status.configured})`
      : '恢复配置文件中的默认日志级别';
  }
}

async function changeRuntimeLogLevel(level) {
  const select = document.getElementById('log-runtime-level');
  try {
    const res = await fetch('/api/logs/level', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ level })
    });
    if (!res.ok) {
      const msg = await res.text();
      alert('切换日志级别失败：' + (msg || res.statusText));
      if (select) select.value = currentLogLevelStatus.current || 'info';
      return;
    }
    const status = await res.json();
    renderLogLevelStatus(status);
  } catch (e) {
    alert('请求失败：' + e.message);
    if (select) select.value = currentLogLevelStatus.current || 'info';
  }
}

async function resetRuntimeLogLevel() {
  await changeRuntimeLogLevel('reset');
}

function parseLogLevel(text, explicitLevel) {
  const key = (explicitLevel || '').toLowerCase().trim();
  if (LOG_LEVELS[key]) return LOG_LEVELS[key];

  const upper = (text || '').toUpperCase();
  if (upper.includes('ERROR') || upper.includes('FAIL')) return LOG_LEVELS.error;
  if (upper.includes('WARN')) return LOG_LEVELS.warn;
  if (upper.includes('DEBUG')) return LOG_LEVELS.debug;
  return LOG_LEVELS.info;
}

function getFilterState() {
  const searchKey = (document.getElementById('log-search')?.value || '').toLowerCase().trim();
  const filterValue = document.getElementById('log-level-filter')?.value || 'all';
  const minRank = LOG_LEVELS[filterValue] ? LOG_LEVELS[filterValue].rank : 0;
  return { searchKey, filterValue, minRank };
}

function matchesFilter(logItem, filter) {
  if (filter.filterValue !== 'all' && logItem.rank < filter.minRank) return false;
  if (!filter.searchKey) return true;
  return logItem.textLower.includes(filter.searchKey) || logItem.level.includes(filter.searchKey);
}

function buildLogLineElement(l) {
  const line = document.createElement('div');
  line.className = 'log-line';

  const timeSpan = document.createElement('span');
  timeSpan.className = 'log-time';
  timeSpan.textContent = `[${l.time}]`;

  const levelSpan = document.createElement('span');
  levelSpan.className = `log-level ${l.cls}`;
  levelSpan.textContent = `[${l.level}]`;

  const textSpan = document.createElement('span');
  textSpan.className = 'log-text';
  textSpan.textContent = l.text;

  line.appendChild(timeSpan);
  line.appendChild(levelSpan);
  line.appendChild(textSpan);
  return line;
}

function appendLogEntry(entry) {
  if (!entry || !entry.text) return;
  lastLogID = Math.max(lastLogID, entry.id || 0);

  const parsed = parseLogLevel(entry.text, entry.level);
  const timeStr = entry.time || new Date().toTimeString().split(' ')[0];

  const logItem = {
    id: entry.id,
    time: timeStr,
    level: parsed.level,
    cls: parsed.cls,
    rank: parsed.rank,
    text: entry.text,
    textLower: entry.text.toLowerCase()
  };

  logs.push(logItem);
  if (logs.length > maxLogs) {
    logs.shift();
  }

  pendingRenderLogs.push(logItem);
  scheduleLogFlush();
}

function scheduleLogFlush() {
  if (logFlushScheduled) return;
  logFlushScheduled = true;
  requestAnimationFrame(flushPendingLogs);
}

function flushPendingLogs() {
  logFlushScheduled = false;
  if (pendingRenderLogs.length === 0) return;

  const terminal = document.getElementById('log-terminal');
  if (!terminal) return;

  const batch = pendingRenderLogs.splice(0, pendingRenderLogs.length);
  const filter = getFilterState();
  const frag = document.createDocumentFragment();
  let added = 0;

  for (let i = 0; i < batch.length; i++) {
    if (matchesFilter(batch[i], filter)) {
      frag.appendChild(buildLogLineElement(batch[i]));
      added++;
    }
  }

  if (added > 0) {
    terminal.appendChild(frag);
    while (terminal.childElementCount > maxLogs) {
      terminal.removeChild(terminal.firstElementChild);
    }
  }

  if (autoScroll && streamMode !== 'idle') {
    scrollToBottom();
  }
}

function renderLogs() {
  pendingRenderLogs = [];
  const terminal = document.getElementById('log-terminal');
  if (!terminal) return;

  const filter = getFilterState();
  const frag = document.createDocumentFragment();

  for (let i = 0; i < logs.length; i++) {
    if (matchesFilter(logs[i], filter)) {
      frag.appendChild(buildLogLineElement(logs[i]));
    }
  }

  terminal.textContent = '';
  terminal.appendChild(frag);

  if (autoScroll && streamMode !== 'idle') {
    scrollToBottom();
  }
}

function scrollToBottom() {
  const terminal = document.getElementById('log-terminal');
  if (terminal) {
    terminal.scrollTop = terminal.scrollHeight;
  }
}

function toggleAutoScroll(enabled) {
  autoScroll = enabled;
  if (enabled) scrollToBottom();
}

function filterLogs() {
  renderLogs();
}

function clearLogs() {
  logs = [];
  pendingRenderLogs = [];
  renderLogs();
}

function toggleStream() {
  streamActive = !streamActive;
  const btn = document.getElementById('btn-pause-stream');
  if (btn) btn.innerText = streamActive ? '暂停' : '继续';
}

function exportLogs() {
  const text = logs.map(l => `[${l.time}] [${l.level}] ${l.text}`).join('\n');
  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `proxy_logs_${Date.now()}.txt`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function openLogs(force) {
  if (force || streamMode === 'idle') {
    fetchLogLevel();
    initLogStream();
  }
  scrollToBottom();
}

function bindControls() {
  const bind = (id, type, handler) => document.getElementById(id).addEventListener(type, handler);
  bind('log-search', 'input', filterLogs);
  bind('log-level-filter', 'change', filterLogs);
  bind('log-runtime-level', 'change', event => changeRuntimeLogLevel(event.target.value));
  bind('btn-reset-log-level', 'click', resetRuntimeLogLevel);
  bind('auto-scroll-toggle', 'change', event => toggleAutoScroll(event.target.checked));
  bind('btn-pause-stream', 'click', toggleStream);
  bind('clearLogs', 'click', clearLogs);
  bind('exportLogs', 'click', exportLogs);
  const terminal = document.getElementById('log-terminal');
  if (terminal) {
    terminal.addEventListener('scroll', function () {
      const isAtBottom = terminal.scrollHeight - terminal.scrollTop - terminal.clientHeight < 25;
      const autoScrollCheckbox = document.getElementById('auto-scroll-toggle');
      if (!isAtBottom && autoScroll) {
        autoScroll = false;
        if (autoScrollCheckbox) autoScrollCheckbox.checked = false;
      }
    });
  }
}

bindControls();
