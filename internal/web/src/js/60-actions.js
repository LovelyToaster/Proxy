// 快捷操作
async function flushDNS() {
  try {
    const res = await fetch('/api/dns/flush', { method: 'POST' });
    if (res.ok) {
      alert('DNS 缓存已成功清空');
      refreshPage(true);
    } else {
      alert((await res.text()).trim() || '清空 DNS 缓存失败');
    }
  } catch (e) {
    alert('请求失败：' + e.message);
  }
}

async function reloadConfig() {
  if (reloading) return;
  reloading = true;
  const button = document.getElementById('reload-button');
  if (button) button.disabled = true;
  try {
    const res = await fetch('/api/reload', { method: 'POST' });
    if (res.ok) {
      alert('配置重新加载成功');
      refreshPage(true);
    } else {
      alert((await res.text()).trim() || '配置重新加载失败');
    }
  } catch (e) {
    alert('请求失败：' + e.message);
  } finally {
    reloading = false;
    if (button) button.disabled = false;
  }
}
