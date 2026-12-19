document.addEventListener('DOMContentLoaded', () => {
  const search = document.getElementById('sourceSearch');
  const links = document.querySelectorAll('.source-link');
  search?.addEventListener('input', () => {
    const query = search.value.toLowerCase().trim();
    links.forEach((link) => { link.hidden = !link.dataset.sourceName.includes(query); });
  });
  const copy = document.getElementById('copySource');
  const status = document.getElementById('copyStatus');
  copy?.addEventListener('click', async () => {
    const source = document.getElementById('sourceCode')?.textContent || '';
    try {
      await navigator.clipboard.writeText(source);
      status.textContent = 'Code copié.';
    } catch {
      status.textContent = 'Copie impossible depuis ce navigateur.';
    }
  });
});
