document.addEventListener('click', async (event) => {
  const button = event.target.closest('[data-copy-link]');
  if (!button) return;
  const input = document.getElementById('sharelink');
  try {
    await navigator.clipboard.writeText(input.value);
    button.textContent = 'Copied';
  } catch {
    input.select();
    document.execCommand('copy');
    button.textContent = 'Copied';
  }
});
