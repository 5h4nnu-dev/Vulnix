// Command palette (⌘K / Ctrl K). Loaded by app.js the first time it opens.
// A native <dialog>, so focus trapping and Escape come for free.
(function () {
  const dlg = document.createElement('dialog');
  dlg.className = 'palette';
  dlg.setAttribute('aria-label', 'Search pages and scans');
  dlg.innerHTML = `
    <input class="palette-input" type="text" placeholder="Go to a page or a scan…" autocomplete="off" spellcheck="false"
      role="combobox" aria-expanded="true" aria-controls="palette-list" aria-autocomplete="list" />
    <ul class="palette-list" id="palette-list" role="listbox"></ul>`;
  document.body.appendChild(dlg);

  const input = dlg.querySelector('input');
  const list = dlg.querySelector('ul');
  const pages = [
    { group: 'Pages', label: 'Dashboard', run: () => navigateTo('dashboard') },
    { group: 'Pages', label: 'New scan', run: () => navigateTo('new-scan') },
    { group: 'Pages', label: 'Scan history', run: () => navigateTo('history') },
    { group: 'Actions', label: 'Switch theme', run: toggleTheme },
  ];
  let scans = [];
  let items = [];
  let sel = 0;

  function render() {
    const q = input.value.trim().toLowerCase();
    items = [...pages, ...scans].filter((it) => !q || `${it.label} ${it.hint || ''}`.toLowerCase().includes(q));
    sel = Math.min(sel, Math.max(items.length - 1, 0));
    let html = '';
    let group = '';
    items.forEach((it, n) => {
      if (it.group !== group) {
        html += `<li class="palette-group" role="presentation">${escapeHtml(it.group)}</li>`;
        group = it.group;
      }
      html += `<li class="palette-item" role="option" id="palette-opt-${n}" data-n="${n}" aria-selected="${n === sel}">
        <span>${escapeHtml(it.label)}</span>${it.hint ? `<span class="palette-hint">${escapeHtml(it.hint)}</span>` : ''}</li>`;
    });
    list.innerHTML = html || '<li class="palette-empty">No matches</li>';
    if (items.length) input.setAttribute('aria-activedescendant', `palette-opt-${sel}`);
    else input.removeAttribute('aria-activedescendant');
    const active = list.querySelector('[aria-selected="true"]');
    if (active) active.scrollIntoView({ block: 'nearest' });
  }

  function choose(n) {
    const it = items[n];
    if (!it) return;
    dlg.close();
    it.run();
  }

  input.addEventListener('input', () => { sel = 0; render(); });
  input.addEventListener('keydown', (e) => {
    if (!items.length) return;
    if (e.key === 'ArrowDown') { sel = (sel + 1) % items.length; render(); e.preventDefault(); }
    else if (e.key === 'ArrowUp') { sel = (sel - 1 + items.length) % items.length; render(); e.preventDefault(); }
    else if (e.key === 'Enter') { choose(sel); e.preventDefault(); }
  });
  list.addEventListener('click', (e) => {
    const li = e.target.closest('[data-n]');
    if (li) choose(Number(li.dataset.n));
  });
  list.addEventListener('mousemove', (e) => {
    const li = e.target.closest('[data-n]');
    if (!li || Number(li.dataset.n) === sel) return;
    sel = Number(li.dataset.n);
    list.querySelectorAll('[data-n]').forEach((el) => el.setAttribute('aria-selected', String(el === li)));
    input.setAttribute('aria-activedescendant', li.id);
  });
  // A click on the backdrop lands on the dialog itself.
  dlg.addEventListener('click', (e) => { if (e.target === dlg) dlg.close(); });

  window.vulnixPalette = {
    async open() {
      if (dlg.open) return;
      input.value = '';
      sel = 0;
      render();
      dlg.showModal();
      input.focus();
      try {
        const { scans: recent } = await api('GET', '/scans?limit=25');
        scans = (recent || []).map((s) => ({
          group: 'Scans',
          label: truncateUrl(s.url, 60),
          hint: formatDate(s.created_at),
          run: () => navigateTo('scan-detail', { id: s.id }),
        }));
        if (dlg.open) render();
      } catch {}
    },
  };
})();
