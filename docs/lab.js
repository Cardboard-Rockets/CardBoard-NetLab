(() => {
  const lab = document.getElementById('lab');
  const controls = document.getElementById('cable-control');
  if (!lab || !controls) return;
  controls.hidden = false;
  function update() {
    const connected = controls.querySelector('input:checked').value === 'up';
    lab.dataset.connected = String(connected);
    document.getElementById('result-text').textContent = connected ? 'Reply from 192.168.10.20' : 'Request timed out';
    document.getElementById('packet-count').textContent = connected ? '4/4' : '0/4';
    document.getElementById('result-detail').textContent = connected ? lab.dataset.good : lab.dataset.bad;
  }
  controls.addEventListener('change', update);
  update();
})();
