const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

let currentScanId = null;
let pollInterval = null;
let apiToken = sessionStorage.getItem('vulnixApiToken') || '';

async function apiFetch(url, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (apiToken) headers.Authorization = `Bearer ${apiToken}`;
  let resp = await fetch(url, { ...opts, headers });
  if (resp.status === 401) {
    const entered = prompt('Enter the Vulnix API token configured as VULNIX_API_TOKEN:');
    if (!entered) return resp;
    apiToken = entered;
    sessionStorage.setItem('vulnixApiToken', apiToken);
    resp = await fetch(url, { ...opts, headers: { ...(opts.headers || {}), Authorization: `Bearer ${apiToken}` } });
    if (resp.status === 401) {
      sessionStorage.removeItem('vulnixApiToken');
      apiToken = '';
    }
  }
  return resp;
}

// ── Navigation ────────────────────────────────────────────────────────────

function showPage(page, data) {
  $$('.page').forEach((p) => p.classList.remove('active'));
  $$('.nav-item').forEach((n) => { n.classList.remove('active'); n.removeAttribute('aria-current'); });
  const pageEl = $(`#page-${page}`);
  // A report belongs to the history section, so History stays marked.
  const navEl = $(`.nav-item[data-page="${page === 'scan-detail' ? 'history' : page}"]`);
  if (pageEl) pageEl.classList.add('active');
  if (navEl) { navEl.classList.add('active'); navEl.setAttribute('aria-current', 'page'); }
  window.scrollTo(0, 0);
  if (page === 'dashboard') loadDashboard();
  if (page === 'history') loadHistory();
  if (page === 'scan-detail' && data?.id) loadScanDetail(data.id);
}

function navigateTo(page, data) {
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (document.startViewTransition && !reduce) document.startViewTransition(() => showPage(page, data));
  else showPage(page, data);
}

$$('.nav-item').forEach((item) => {
  item.addEventListener('click', (e) => { e.preventDefault(); navigateTo(item.dataset.page); });
});
$('#brand-link').addEventListener('click', (e) => { e.preventDefault(); navigateTo('dashboard'); });

async function api(method, path, body) {
  const opts = { method, headers: { 'Content-Type': 'application/json' } };
  if (body) opts.body = JSON.stringify(body);
  const resp = await apiFetch(`/api${path}`, opts);
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({ error: resp.statusText }));
    throw new Error(err.error || err.message || 'Request failed');
  }
  if (resp.status === 204) return null;
  return resp.json();
}

// ── Formatting helpers ────────────────────────────────────────────────────

function escapeHtml(str) {
  if (str == null) return '';
  return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function toDate(dateStr) {
  return new Date(dateStr + (dateStr.includes('Z') || dateStr.includes('+') ? '' : 'Z'));
}

function formatDate(dateStr) {
  if (!dateStr) return '—';
  const d = toDate(dateStr);
  return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) +
    ', ' + d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
}

function formatTime(dateStr) {
  if (!dateStr) return '—';
  return toDate(dateStr).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function cap(s) {
  s = String(s || '');
  return s ? s[0].toUpperCase() + s.slice(1) : '';
}

function plural(n, one, many = one + 's') {
  return `${n} ${n === 1 ? one : many}`;
}

function severityBadge(severity) {
  return `<span class="badge badge-${escapeHtml(severity)}">${escapeHtml(cap(severity))}</span>`;
}

function statusBadge(status) {
  return `<span class="badge badge-${escapeHtml(status)}">${escapeHtml(cap(status))}</span>`;
}

function riskPill(score, level) {
  if (score == null) return '<span class="risk">—</span>';
  return `<span class="risk" title="Risk level: ${escapeHtml(level || 'info')}"><span class="sev-mark sev-${escapeHtml(level || 'info')}" aria-hidden="true"></span><span>${Math.round(score)}<span class="unit">/100</span></span></span>`;
}

function truncateUrl(url, maxLen = 50) {
  if (!url) return '';
  try {
    const u = new URL(url);
    const display = u.hostname + (u.port ? ':' + u.port : '') + u.pathname;
    return display.length > maxLen ? display.slice(0, maxLen) + '…' : display;
  } catch {
    return url.length > maxLen ? url.slice(0, maxLen) + '…' : url;
  }
}

const ACRONYMS = new Set(['ai', 'api', 'cors', 'csrf', 'dom', 'http', 'idor', 'jwt', 'sql', 'ssrf', 'ssti', 'url', 'xss', 'xxe']);

// "sql_injection" → "SQL injection", "ai_payloads" → "AI payloads".
function formatStage(stage) {
  const words = (stage || '').replace(/_/g, ' ').split(' ');
  return cap(words.map((w) => (ACRONYMS.has(w.toLowerCase()) ? w.toUpperCase() : w)).join(' '));
}

function formatCatName(cat) {
  return formatStage(cat);
}

// One report section: a mono label and heading pinned in the left rail on
// wide screens, content on the right. Numbering comes from a CSS counter.
function section(label, title, note, body) {
  return `
    <section class="sec">
      <div class="wrap split">
        <header class="split-head">
          <p class="sec-label" aria-hidden="true">${label}</p>
          <h2 class="sec-title">${title}</h2>
          ${note ? `<p class="sec-note">${note}</p>` : ''}
        </header>
        <div class="split-body">${body}</div>
      </div>
    </section>`;
}

// Report sections render at different times; alternate the Mist band across
// whichever ones exist, in page order.
function stripeSections() {
  $$('#page-scan-detail .sec').forEach((s, i) => s.classList.toggle('band', i % 2 === 1));
}

function scanRow(s, { withCount = false } = {}) {
  return `
    <button type="button" class="scan-list-item" onclick="navigateTo('scan-detail', { id: '${s.id}' })">
      <span class="scan-list-url">${escapeHtml(truncateUrl(s.url, 80))}</span>
      <span class="scan-list-cell">${statusBadge(s.status)}</span>
      <span class="scan-list-cell">${riskPill(s.risk_score, s.risk_level)}</span>
      ${withCount ? `<span class="scan-list-cell cell-count">${s.vulnerability_count || 0}</span>` : ''}
      <span class="scan-list-cell cell-date">${formatDate(s.created_at)}</span>
    </button>`;
}

// ── Dashboard ─────────────────────────────────────────────────────────────

async function loadDashboard() {
  try {
    const [stats, activity] = await Promise.all([
      api('GET', '/stats/summary'),
      api('GET', '/stats/recent-activity'),
    ]);
    $('#stat-total-scans').textContent = stats.total_scans || 0;
    $('#stat-total-vulns').textContent = stats.total_vulnerabilities || 0;
    $('#stat-avg-risk').innerHTML = stats.avg_risk_score ? `${Math.round(stats.avg_risk_score)}<span class="unit">/100</span>` : '—';
    $('#stat-critical-count').textContent = stats.critical_count || 0;

    const recentList = $('#recent-scans-list');
    if (!activity.recent_scans || activity.recent_scans.length === 0) {
      recentList.innerHTML = `<div class="empty-state">No scans yet.<button type="button" class="link-btn" onclick="navigateTo('new-scan')">Start a scan</button></div>`;
    } else {
      recentList.innerHTML = activity.recent_scans.map((s) => scanRow(s)).join('');
    }

    const breakdown = $('#vuln-breakdown');
    const sevCounts = [
      { key: 'critical', label: 'Critical', count: stats.critical_count || 0 },
      { key: 'high', label: 'High', count: stats.high_count || 0 },
      { key: 'medium', label: 'Medium', count: stats.medium_count || 0 },
      { key: 'low', label: 'Low', count: stats.low_count || 0 },
    ];
    const maxCount = Math.max(...sevCounts.map((s) => s.count), 1);
    const total = sevCounts.reduce((sum, s) => sum + s.count, 0);

    if (total === 0) {
      breakdown.innerHTML = '<div class="empty-state">No vulnerabilities recorded yet.</div>';
    } else {
      breakdown.innerHTML = `
        <ul class="sev-chart">
          ${sevCounts.map((s) => `
            <li class="sev-row" tabindex="0" data-tip="${s.label}: ${plural(s.count, 'vulnerability', 'vulnerabilities')}, ${Math.round((s.count / total) * 100)}% of ${total}">
              <span class="sev-row-label"><span class="sev-mark sev-${s.key}" aria-hidden="true"></span>${s.label}</span>
              <span class="sev-row-track">
                ${s.count ? `<span class="sev-row-bar" style="--v:${s.count / maxCount};background:var(--sev-${s.key})"></span>` : ''}
                <span class="sev-row-value">${s.count}</span>
              </span>
            </li>`).join('')}
        </ul>
        ${stats.hardening_count ? `<p class="sev-note">Not counted here: ${plural(stats.hardening_count, 'hardening gap')}.</p>` : ''}`;
    }
  } catch (err) {
    console.error('Dashboard load failed:', err);
  }
}

// ── New scan ──────────────────────────────────────────────────────────────

$('#btn-start-scan').addEventListener('click', startScan);
$('#scan-url-input').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') startScan();
});

async function startScan() {
  const urlInput = $('#scan-url-input');
  const url = urlInput.value.trim();
  if (!url) { urlInput.focus(); return; }

  const mode = $('#scan-mode') ? $('#scan-mode').value : 'deterministic';
  const useAi = mode !== 'deterministic';
  const authorized = $('#opt-authorized') ? $('#opt-authorized').checked : false;

  if (useAi && !authorized) {
    alert('Hybrid and agent modes need you to confirm authorisation. Tick "I am authorised to test this target".');
    return;
  }

  const options = {
    checkHeaders: $('#opt-headers').checked,
    checkCors: $('#opt-cors').checked,
    checkSqlInjection: $('#opt-sqli').checked,
    checkXss: $('#opt-xss').checked,
    checkOpenRedirect: $('#opt-redirect').checked,
    checkCommandInjection: $('#opt-cmdi') ? $('#opt-cmdi').checked : true,
    checkPathTraversal: $('#opt-traversal') ? $('#opt-traversal').checked : true,
    checkSsrf: $('#opt-ssrf') ? $('#opt-ssrf').checked : true,
    checkPromptInjection: $('#opt-promptinj') ? $('#opt-promptinj').checked : true,
    checkHttpMethods: $('#opt-methods').checked,
    checkRateLimit: $('#opt-ratelimit').checked,
    checkSensitiveFiles: $('#opt-files').checked,
  };

  const btn = $('#btn-start-scan');
  btn.disabled = true;
  btn.innerHTML = '<span class="pulse-dot" aria-hidden="true"></span> Starting…';

  try {
    const scan = await api('POST', '/scans', { url, options, mode, useAi, authorized });
    currentScanId = scan.id;

    const progressCard = $('#scan-progress-card');
    progressCard.classList.remove('hidden');
    $('#scan-progress-bar').style.width = '0%';
    $('#scan-progress-percent').textContent = '0%';
    $('#scan-status-text').textContent = 'Scanning…';
    $('#scan-stage-text').textContent = 'Starting…';
    $('#scan-live-events').innerHTML = '';
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    progressCard.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });

    startPolling(scan.id);
  } catch (err) {
    alert('Failed to start scan: ' + err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Start scan';
  }
}

function startPolling(scanId) {
  stopPolling();
  let lastEventCount = 0;
  pollInterval = setInterval(async () => {
    try {
      const status = await api('GET', `/scans/${scanId}/status`);
      $('#scan-progress-bar').style.width = status.progress + '%';
      $('#scan-progress-percent').textContent = status.progress + '%';
      $('#scan-stage-text').textContent = formatStage(status.current_stage || 'finalizing');

      const { events } = await api('GET', `/scans/${scanId}/events`);
      if (events.length > lastEventCount) {
        const container = $('#scan-live-events');
        const newEvents = events.slice(lastEventCount);
        for (const e of newEvents) {
          const div = document.createElement('div');
          div.className = `live-event ${e.event_type}`;
          div.textContent = `${formatStage(e.stage)} · ${e.title}`;
          container.prepend(div);
        }
        lastEventCount = events.length;
        while (container.children.length > 20) {
          container.removeChild(container.lastChild);
        }
      }

      if (['completed', 'incomplete', 'cancelled', 'failed'].includes(status.status)) {
        stopPolling();
        const labels = { completed: 'Scan complete', incomplete: 'Scan incomplete: coverage is limited', cancelled: 'Scan cancelled', failed: 'Scan failed' };
        $('#scan-status-text').textContent = labels[status.status];
        if (status.status === 'completed') {
          $('#scan-progress-bar').style.width = '100%';
          $('#scan-progress-percent').textContent = '100%';
        }
        setTimeout(() => {
          navigateTo('scan-detail', { id: scanId });
          $('#scan-progress-card').classList.add('hidden');
          $('#scan-url-input').value = '';
        }, 1500);
      }
    } catch {}
  }, 1500);
}

function stopPolling() {
  if (pollInterval) {
    clearInterval(pollInterval);
    pollInterval = null;
  }
}

// ── History ───────────────────────────────────────────────────────────────

async function loadHistory() {
  const container = $('#history-list');
  container.innerHTML = '<div class="empty-state">Loading…</div>';
  try {
    const { scans } = await api('GET', '/scans?limit=50');
    if (!scans || scans.length === 0) {
      container.innerHTML = `<div class="empty-state">No scans yet.<button type="button" class="link-btn" onclick="navigateTo('new-scan')">Start a scan</button></div>`;
      return;
    }
    container.innerHTML = `
      <div class="scan-list-head" aria-hidden="true"><span>Target</span><span>Status</span><span>Risk</span><span>Vulnerabilities</span><span>Started</span></div>
      ${scans.map((s) => scanRow(s, { withCount: true })).join('')}`;
  } catch (err) {
    container.innerHTML = `<div class="empty-state">Failed to load: ${escapeHtml(err.message)}</div>`;
  }
}

// ── Scan report ───────────────────────────────────────────────────────────

function renderScanHeader(scan, vulnCount, hardeningCount) {
  let host = scan.url;
  let rest = '';
  try {
    const u = new URL(scan.url);
    host = u.host;
    rest = u.pathname + u.search;
  } catch {}

  const sevParts = [
    ['critical', scan.critical_count], ['high', scan.high_count],
    ['medium', scan.medium_count], ['low', scan.low_count],
  ].filter(([, n]) => n);

  const lead = scan.executive_summary
    ? `<p class="detail-lead">${escapeHtml(scan.executive_summary)}</p>`
    : `<p class="detail-lead detail-lead-muted">${cap(escapeHtml(scan.mode || 'deterministic'))} scan: ${plural(vulnCount, 'vulnerability', 'vulnerabilities')} and ${plural(hardeningCount, 'hardening gap')}.${scan.status === 'incomplete' ? ' Coverage is incomplete.' : ''}</p>`;

  return `
    <p class="sec-label" aria-hidden="true">Scan report</p>
    <h1 class="detail-title">${escapeHtml(host)}${rest && rest !== '/' ? `<span class="path">${escapeHtml(rest)}</span>` : ''}</h1>
    ${lead}
    <dl class="facts">
      <div class="fact"><dt>Risk score</dt><dd>${scan.risk_score != null ? `${Math.round(scan.risk_score)}<span class="unit">/100</span>` : '—'}</dd></div>
      <div class="fact"><dt>Vulnerabilities</dt><dd>${scan.vulnerability_count || 0}</dd></div>
      <div class="fact"><dt><span class="sev-mark sev-critical" aria-hidden="true"></span>Critical</dt><dd>${scan.critical_count || 0}</dd></div>
      <div class="fact"><dt>Hardening gaps</dt><dd>${scan.hardening_count || 0}</dd></div>
    </dl>
    <dl class="meta-row">
      <div><dt>Status</dt><dd>${statusBadge(scan.status)}</dd></div>
      ${sevParts.length ? `<div><dt>Severity</dt><dd>${sevParts.map(([k, n]) => `<span class="badge badge-${k}">${n} ${k}</span>`).join('')}</dd></div>` : ''}
      ${scan.prompt_injection_count ? `<div><dt>Prompt injection</dt><dd><span class="badge badge-critical">${scan.prompt_injection_count} confirmed</span></dd></div>` : ''}
      <div><dt>Mode</dt><dd>${escapeHtml(cap(scan.mode || 'deterministic'))}${scan.use_ai ? ' · AI' : ''}</dd></div>
      ${scan.llm_model ? `<div><dt>Model</dt><dd>${escapeHtml(scan.llm_model)}</dd></div>` : ''}
      <div><dt>Started</dt><dd>${formatDate(scan.created_at)}</dd></div>
      <div><dt>Finished</dt><dd>${formatDate(scan.completed_at)}</dd></div>
      <div><dt>Target</dt><dd>${escapeHtml(scan.url)}</dd></div>
    </dl>`;
}

async function loadScanDetail(scanId) {
  currentScanId = scanId;
  const infoContainer = $('#detail-scan-info');
  const vulnsContainer = $('#detail-vulns-section');
  const payloadsContainer = $('#detail-payloads-section');
  const eventsContainer = $('#detail-events-section');
  const piContainer = $('#detail-promptinj-section');
  const agentContainer = $('#detail-agent-section');
  const aiPayContainer = $('#detail-aipayloads-section');
  infoContainer.innerHTML = '<div class="empty-state">Loading…</div>';
  vulnsContainer.innerHTML = '';
  payloadsContainer.innerHTML = '';
  eventsContainer.innerHTML = '';
  if (piContainer) piContainer.innerHTML = '';
  if (agentContainer) agentContainer.innerHTML = '';
  if (aiPayContainer) aiPayContainer.innerHTML = '';

  try {
    const { scan, vulnerabilities, events } = await api('GET', `/scans/${scanId}`);
    const vulnList = (vulnerabilities || []).filter((v) => v.kind !== 'hardening');
    const hardeningList = (vulnerabilities || []).filter((v) => v.kind === 'hardening');

    infoContainer.innerHTML = renderScanHeader(scan, vulnList.length, hardeningList.length);

    const emptyNote = scan.status === 'completed'
      ? 'No vulnerabilities found in the tested surfaces.'
      : `No findings recorded. The scan is ${escapeHtml(scan.status || 'in an unknown state')}, so coverage is incomplete.`;
    const hardeningBlock = hardeningList.length > 0 ? `
      <div class="hardening-head">
        <h3>${plural(hardeningList.length, 'hardening gap')}</h3>
        <p>Missing defences rather than exploitable flaws.</p>
      </div>
      <div class="disclosure-list">${hardeningList.map((v, i) => renderVulnCard(v, i + vulnList.length)).join('')}</div>` : '';

    vulnsContainer.innerHTML = section(
      'Findings',
      vulnList.length ? plural(vulnList.length, 'vulnerability', 'vulnerabilities') : 'No vulnerabilities',
      vulnList.length ? 'Open a finding for its evidence, payload and fix.' : '',
      `${vulnList.length
        ? `<div class="disclosure-list">${vulnList.map((v, i) => renderVulnCard(v, i)).join('')}</div>`
        : `<p class="empty-state">${emptyNote}</p>`}
       ${hardeningBlock}`,
    );

    if (events && events.length > 0) {
      eventsContainer.innerHTML = section(
        'Timeline',
        plural(events.length, 'event'),
        'Everything the scanner logged, in order.',
        `<ol class="timeline">
          ${events.map((e) => `
            <li class="event-item ${escapeHtml(e.event_type)}">
              <span class="event-time">${formatTime(e.timestamp)}</span>
              <div class="event-main">
                <div class="event-title"><span class="sev-mark" aria-hidden="true"></span>${escapeHtml(e.title)}</div>
                ${e.description ? `<div class="event-desc">${escapeHtml(e.description)}</div>` : ''}
                <div class="event-stage">${escapeHtml(formatStage(e.stage))}${['warning', 'error', 'finding', 'agent_finding'].includes(e.event_type) ? ` · ${escapeHtml(formatStage(e.event_type))}` : ''}</div>
              </div>
            </li>`).join('')}
        </ol>`,
      );
    }
    stripeSections();

    if (['completed', 'incomplete'].includes(scan.status) && vulnerabilities && vulnerabilities.length > 0) {
      loadPayloads(scanId, payloadsContainer);
    }

    // AI result panels (defensive: older scans have none)
    loadAiPanels(scanId, scan, {
      promptInjection: piContainer,
      agent: agentContainer,
      aiPayloads: aiPayContainer,
    });

    if (scan.status === 'running' || scan.status === 'pending') {
      startDetailPolling(scanId);
    }
  } catch (err) {
    infoContainer.innerHTML = `<div class="empty-state">Failed to load: ${escapeHtml(err.message)}</div>`;
  }
}

async function loadAiPanels(scanId, scan, containers) {
  try {
    const [pi, agent, ai] = await Promise.all([
      api('GET', `/scans/${scanId}/prompt-injection`).catch(() => ({ tests: [] })),
      api('GET', `/scans/${scanId}/agent-trace`).catch(() => ({ steps: [] })),
      api('GET', `/scans/${scanId}/ai-payloads`).catch(() => ({ ai_payloads: [] })),
    ]);

    if (containers.promptInjection && pi.tests && pi.tests.length > 0) {
      const detected = pi.tests.filter((t) => t.detected).length;
      containers.promptInjection.innerHTML = section(
        'Prompt injection',
        `${detected} of ${plural(pi.tests.length, 'test')} confirmed`,
        'Checks for instructions that hijack an AI feature on the target.',
        `<div class="table-wrap">
          <table class="ai-table">
            <thead><tr><th>Endpoint</th><th>Technique</th><th>Result</th></tr></thead>
            <tbody>
              ${pi.tests.map((t) => `
                <tr>
                  <td class="mono">${escapeHtml(truncateUrl(t.endpoint, 60))}</td>
                  <td>${escapeHtml(t.technique)}</td>
                  <td>${t.detected ? '<span class="badge badge-critical">Confirmed</span>' : '<span class="badge badge-info">Not detected</span>'}</td>
                </tr>`).join('')}
            </tbody>
          </table>
        </div>`,
      );
    }

    if (containers.agent && agent.steps && agent.steps.length > 0) {
      const blocked = agent.steps.filter((s) => s.injection_flagged).length;
      containers.agent.innerHTML = section(
        'Agent trace',
        plural(agent.steps.length, 'step'),
        `Each action the AI agent took, in order.${blocked ? ` ${plural(blocked, 'injection attempt')} blocked.` : ''}`,
        `<ol class="agent-trace">
          ${agent.steps.map((s) => `
            <li class="agent-step ${s.injection_flagged ? 'flagged' : ''}">
              <span class="agent-step-no">${String(s.step_no).padStart(2, '0')}</span>
              <span class="agent-step-action">${escapeHtml(s.action)}</span>
              ${s.injection_flagged ? '<span class="badge badge-critical">Injection blocked</span>' : '<span></span>'}
            </li>`).join('')}
        </ol>`,
      );
    }

    if (containers.aiPayloads && ai.ai_payloads && ai.ai_payloads.length > 0) {
      const groups = {};
      for (const p of ai.ai_payloads) (groups[p.vuln_type || 'other'] ||= []).push(p);
      containers.aiPayloads.innerHTML = section(
        'AI payloads',
        `${ai.ai_payloads.length} written by the model`,
        'Payloads the model wrote for this target, grouped by vulnerability type.',
        `<div class="disclosure-list">
          ${Object.entries(groups).map(([type, list], gi) => `
            <details class="disclosure">
              <summary>
                <span class="summary-main"><span class="summary-title">${escapeHtml(formatCatName(type))}</span></span>
                <span class="summary-side"><span class="summary-meta">${plural(list.length, 'payload')}</span><span class="chev" aria-hidden="true"></span></span>
              </summary>
              <div class="disclosure-body payload-list">
                ${list.map((p, pi) => renderPayloadBlock(`ai-${gi}-${pi}`, p.payload, p.model ? escapeHtml(p.model) : '', p.rationale ? `<div class="payload-desc">${escapeHtml(p.rationale)}</div>` : '')).join('')}
              </div>
            </details>`).join('')}
        </div>`,
      );
    }
    stripeSections();
  } catch (err) {
    console.error('Failed to load AI panels:', err);
  }
}

function renderVulnCard(v, index) {
  const field = (label, html, cls = '') => `<div class="vuln-field ${cls}"><dt>${label}</dt><dd>${html}</dd></div>`;
  return `
    <details class="disclosure vuln-card" id="vuln-${index}" data-sev="${escapeHtml(v.severity)}">
      <summary class="vuln-card-header">
        <span class="summary-main">
          <span class="summary-title">${escapeHtml(v.title)}</span>
          ${v.affected_endpoint ? `<span class="vuln-card-endpoint">${escapeHtml(v.affected_endpoint)}</span>` : ''}
        </span>
        <span class="summary-side">
          <span class="summary-meta">
            ${severityBadge(v.severity)}
            ${v.cvss_score != null ? `<span>CVSS ${escapeHtml(v.cvss_score)}</span>` : ''}
          </span>
          <span class="chev" aria-hidden="true"></span>
        </span>
      </summary>
      <dl class="disclosure-body vuln-fields">
        ${field('Description', escapeHtml(v.description))}
        ${v.payload ? field('Payload', `<code class="code">${escapeHtml(v.payload)}</code>`) : ''}
        ${v.evidence ? field('Evidence', `<code class="code">${escapeHtml(v.evidence)}</code>`) : ''}
        ${v.ai_explanation ? field('Detailed analysis', escapeHtml(v.ai_explanation)) : ''}
        ${v.exploitation ? field('Possible exploit', escapeHtml(v.exploitation)) : ''}
        ${field('Remediation', escapeHtml(v.remediation), 'vuln-field-fix')}
      </dl>
    </details>
  `;
}

function startDetailPolling(scanId) {
  stopPolling();
  pollInterval = setInterval(async () => {
    try {
      const status = await api('GET', `/scans/${scanId}/status`);
      if (['completed', 'incomplete', 'cancelled', 'failed'].includes(status.status)) {
        stopPolling();
        loadScanDetail(scanId);
      }
    } catch {}
  }, 2000);
}

async function loadPayloads(scanId, container) {
  try {
    const data = await api('GET', `/scans/${scanId}/payloads`);
    if (!data.payload_sets || data.payload_sets.length === 0) {
      container.innerHTML = '';
      stripeSections();
      return;
    }
    container.innerHTML = section(
      'Test payloads',
      `${data.total_payloads} payloads in ${plural(data.payload_sets.length, 'set')}`,
      'Follow-up payloads for each detected issue, for authorised manual testing.',
      `<div class="disclosure-list" id="payload-sets">
        ${data.payload_sets.map((set, si) => renderPayloadSet(set, si)).join('')}
      </div>`,
    );
    stripeSections();
  } catch (err) {
    console.error('Failed to load payloads:', err);
  }
}

function renderPayloadSet(set, setIndex) {
  const categories = groupPayloadsByType(set.payloads);
  const catKeys = Object.keys(categories);
  const severityClass = (set.detected_severity || [])[0] || 'medium';
  return `
    <details class="disclosure payload-set" id="payload-set-${setIndex}">
      <summary class="payload-set-header">
        <span class="summary-main">
          <span class="summary-title">${escapeHtml(set.name)}</span>
        </span>
        <span class="summary-side">
          <span class="summary-meta">
            <span class="badge badge-${escapeHtml(severityClass)}">${set.detected_instances} detected</span>
            <span>${plural(set.total_payloads, 'payload')}</span>
          </span>
          <span class="chev" aria-hidden="true"></span>
        </span>
      </summary>
      <div class="disclosure-body">
        <div class="payload-cat-tabs">
          ${catKeys.map((cat, i) => `
            <button type="button" class="payload-cat-tab ${i === 0 ? 'active' : ''}" onclick="switchPayloadCat(${setIndex}, '${cat}', this)">
              ${escapeHtml(formatCatName(cat))}<span class="cat-count">${categories[cat].length}</span>
            </button>
          `).join('')}
        </div>
        ${catKeys.map((cat, i) => `
          <div class="payload-cat-content ${i === 0 ? 'active' : ''}" id="pcat-${setIndex}-${cat}">
            ${categories[cat].map((p, pi) => renderPayloadItem(p, setIndex, cat, pi)).join('')}
          </div>
        `).join('')}
      </div>
    </details>
  `;
}

function renderPayloadBlock(id, payload, label, extra = '') {
  return `
    <div class="payload-item">
      <div class="payload-item-header">
        <span class="payload-type">${label}</span>
        <button type="button" class="btn-copy" onclick="copyPayload('${id}')">Copy</button>
      </div>
      <pre class="payload-code" id="${id}">${escapeHtml(payload)}</pre>
      ${extra}
    </div>`;
}

function renderPayloadItem(p, setIndex, cat, pi) {
  return renderPayloadBlock(
    `p-${setIndex}-${cat}-${pi}`,
    p.payload,
    '',
    `<div class="payload-desc">${escapeHtml(p.description)}</div>
     <div class="payload-expected"><strong>Expected:</strong> ${escapeHtml(p.expected_behavior)}</div>`,
  );
}

function groupPayloadsByType(payloads) {
  const groups = {};
  for (const p of payloads) {
    if (!groups[p.type]) groups[p.type] = [];
    groups[p.type].push(p);
  }
  return groups;
}

function switchPayloadCat(setIndex, cat, btn) {
  const set = $(`#payload-set-${setIndex}`);
  if (!set) return;
  set.querySelectorAll('.payload-cat-tab').forEach(t => t.classList.remove('active'));
  set.querySelectorAll('.payload-cat-content').forEach(c => c.classList.remove('active'));
  btn.classList.add('active');
  const content = $(`#pcat-${setIndex}-${cat}`);
  if (content) content.classList.add('active');
}

function copyPayload(id) {
  const el = document.getElementById(id);
  if (!el) return;
  navigator.clipboard.writeText(el.textContent).then(() => {
    const btn = el.parentElement.querySelector('.btn-copy');
    if (!btn) return;
    btn.textContent = 'Copied';
    btn.dataset.copied = '';
    setTimeout(() => {
      btn.textContent = 'Copy';
      delete btn.dataset.copied;
    }, 1500);
  });
}

$('#btn-download-report').addEventListener('click', async () => {
  if (!currentScanId) return;
  try {
    const resp = await apiFetch(`/api/scans/${currentScanId}/report`);
    if (!resp.ok) throw new Error('Failed to generate report');
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `vulnix-report-${currentScanId.slice(0, 8)}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  } catch (err) {
    alert('Download failed: ' + err.message);
  }
});

$('#btn-download-docx').addEventListener('click', async () => {
  if (!currentScanId) return;
  const btn = $('#btn-download-docx');
  const original = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = 'Generating…';
  try {
    const resp = await apiFetch(`/api/scans/${currentScanId}/report.docx`);
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({ error: 'Failed to generate DOCX report' }));
      throw new Error(err.error || 'Failed to generate DOCX report');
    }
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `vulnix-report-${currentScanId.slice(0, 8)}.docx`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  } catch (err) {
    alert('DOCX download failed: ' + err.message);
  } finally {
    btn.disabled = false;
    btn.innerHTML = original;
  }
});

$('#btn-delete-scan').addEventListener('click', async () => {
  if (!currentScanId) return;
  if (!confirm('Delete this scan and all its data?')) return;
  try {
    await api('DELETE', `/scans/${currentScanId}`);
    navigateTo('history');
  } catch (err) {
    alert('Delete failed: ' + err.message);
  }
});

$('#btn-back-from-detail').addEventListener('click', () => {
  stopPolling();
  navigateTo('history');
});

// ── Theme ─────────────────────────────────────────────────────────────────
// Follows the system until the toggle is used; the choice is saved, and the
// inline script in <head> applies it before first paint.

function currentTheme() {
  return document.documentElement.dataset.theme ||
    (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
}

function syncThemeButton() {
  const dark = currentTheme() === 'dark';
  const btn = $('#btn-theme');
  btn.setAttribute('aria-pressed', String(dark));
  btn.title = dark ? 'Switch to light theme' : 'Switch to dark theme';
}

function toggleTheme() {
  const next = currentTheme() === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem('vulnix-theme', next); } catch {}
  syncThemeButton();
}

$('#btn-theme').addEventListener('click', toggleTheme);
window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', syncThemeButton);

// ── Command palette (⌘K), loaded on first use ─────────────────────────────

let paletteScript = null;
function openPalette() {
  if (!paletteScript) {
    paletteScript = new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.src = '/palette.js';
      s.onload = resolve;
      s.onerror = reject;
      document.head.appendChild(s);
    });
  }
  paletteScript.then(() => window.vulnixPalette.open()).catch(() => { paletteScript = null; });
}

$('#btn-palette').addEventListener('click', openPalette);
document.addEventListener('keydown', (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    openPalette();
  }
});
if (!/Mac|iPhone|iPad/.test(navigator.platform)) $('#palette-kbd').textContent = 'Ctrl K';

// ── AI status ─────────────────────────────────────────────────────────────

async function fetchAiStatus() {
  const chip = document.getElementById('ai-status-chip');
  const text = document.getElementById('ai-status-text');
  if (!chip || !text) return;
  try {
    const status = await api('GET', '/ai/status');
    if (!status.enabled) {
      chip.classList.add('ai-off');
      text.textContent = 'AI is off, so only deterministic mode runs';
    } else if (status.reachable) {
      chip.classList.add('ai-on');
      text.textContent = `AI ready: ${status.provider} · ${status.model || plural(status.models.length, 'model')}`;
    } else {
      chip.classList.add('ai-off');
      text.textContent = `AI provider unreachable (${status.provider})`;
    }
  } catch {
    chip.classList.add('ai-off');
    text.textContent = 'AI status unavailable';
  }
}

function init() {
  // Pages are swapped in place, so a reload should start at the top.
  if ('scrollRestoration' in history) history.scrollRestoration = 'manual';
  syncThemeButton();
  showPage('dashboard');
  fetchAiStatus();
}

init();
