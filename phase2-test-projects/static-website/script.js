document.addEventListener('DOMContentLoaded', () => {
  const btn = document.getElementById('actionBtn');
  const output = document.getElementById('output');

  if (btn && output) {
    btn.addEventListener('click', () => {
      output.textContent = 'Button clicked at ' + new Date().toLocaleTimeString();
    });
  }
});
