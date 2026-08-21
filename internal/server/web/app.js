const state = {
  inventory: null,
  session: { auth: {}, capabilities: {}, file_roots: [], csrf_token: '', max_rows: 500 },
  tab: 'overview',
  db: { database: null, table: null, tables: [], schema: null, page: null, sort: '', dir: 'asc', offset: 0, limit: 50 },
  files: { path: null, listing: null, file: null },
  updates: { selected: new Set(), job: null, poll: null },
};

const $ = (id) => document.getElementById(id);

const escapeHtml = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => (
  { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
));

const bytes = (n) => {
  if (n === null || n === undefined) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let value = Number(n), unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit++; }
  return `${value < 10 && unit > 0 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
};

const duration = (seconds) => {
  const d = Math.floor(seconds / 86400), h = Math.floor((seconds % 86400) / 3600);
  return d > 0 ? `${d}d ${h}h` : `${h}h ${Math.floor((seconds % 3600) / 60)}m`;
};

const ago = (iso) => {
  if (!iso) return 'never';
  const mins = Math.round((Date.now() - new Date(iso).getTime()) / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  if (mins < 1440) return `${Math.round(mins / 60)}h ago`;
  return `${Math.round(mins / 1440)}d ago`;
};

const stateDot = (s) => {
  const kind = s === 'active' ? 'ok' : s === 'activating' ? 'warn' : s ? 'bad' : 'warn';
  return `<span class="dot ${kind}"></span>`;
};

const row = (key, value) => value === null || value === undefined || value === ''
  ? '' : `<div class="row"><div class="k">${escapeHtml(key)}</div><div class="v">${value}</div></div>`;

async function api(path, options = {}) {
  const response = await fetch(path, {
    cache: 'no-store',
    ...options,
    headers: { 'X-Constellation-Token': state.session.csrf_token, ...(options.headers || {}) },
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
  return payload;
}

/* ---------- tabs ---------- */

function showTab(name) {
  state.tab = name;
  document.querySelectorAll('nav button').forEach((button) => {
    button.setAttribute('aria-selected', String(button.dataset.tab === name));
  });
  document.querySelectorAll('section[data-panel]').forEach((panel) => {
    panel.classList.toggle('hidden', panel.dataset.panel !== name);
  });

  if (name === 'databases' && !state.db.database) renderDatabaseList();
  if (name === 'files' && !state.files.listing) openFolder(state.session.file_roots[0]);
  if (name === 'accounts') renderAccounts();
  if (name === 'updates') renderUpdates();
}

/* ---------- overview ---------- */

function runtimeText(project) {
  const r = project.runtime || {};
  if (r.kind === 'php-fpm') {
    const s = r.status;
    const load = s ? ` · ${s.active_processes} busy of ${r.max_children || '?'}` : '';
    return `PHP ${escapeHtml(r.version)} <span class="sub">pool ${escapeHtml(r.pool)}${escapeHtml(load)}</span>`;
  }
  if (r.kind === 'proxy') return `${escapeHtml(r.process || 'proxy')} <span class="sub">port ${escapeHtml(r.port)}</span>`;
  return 'Static files <span class="sub">served by nginx</span>';
}

function databaseText(db) {
  if (!db || !db.name) return '<span class="sub">none</span>';
  const open = `<button class="link" onclick="openDatabase('${escapeHtml(db.name)}')">browse</button>`;
  if (db.engine === 'sqlite') {
    return `SQLite <code>${escapeHtml(db.name)}</code> <span class="sub">${db.size_mb} MB · ${db.tables} tables</span> ${open}`;
  }
  const size = db.size_mb ? ` · ${db.size_mb} MB · ${db.tables} tables` : '';
  return `${escapeHtml(db.engine)} <code>${escapeHtml(db.name)}</code><span class="sub">${escapeHtml(size)}</span> ${open}`
    + (db.user ? `<div class="sub">user ${escapeHtml(db.user)} @ ${escapeHtml(db.host || 'localhost')}</div>` : '');
}

function renderOverview(data) {
  $('host').textContent = data.host.hostname || 'Constellation';
  $('hostmeta').textContent = [
    data.host.os, `kernel ${data.host.kernel}`, `${data.host.cpu_cores} cores`,
    `up ${duration(data.host.uptime_seconds)}`, data.host.public_ip,
  ].filter(Boolean).join(' · ');
  $('generated').textContent = `updated ${ago(data.generated_at)}`;

  const r = data.resources;
  const memUsed = r.memory_total - r.memory_available;
  $('stats').innerHTML = [
    { label: 'Projects', value: data.projects.length },
    { label: 'Memory', value: `${bytes(memUsed)} / ${bytes(r.memory_total)}`, pct: (memUsed / r.memory_total) * 100 },
    { label: 'Disk', value: `${bytes(r.disk_used)} / ${bytes(r.disk_total)}`, pct: r.disk_percent },
    { label: 'Load (1m)', value: (data.host.load || [0])[0], pct: ((data.host.load || [0])[0] / data.host.cpu_cores) * 100 },
    { label: 'PHP', value: (data.runtimes.php || []).join(', ') || '—' },
    { label: 'Database', value: (data.runtimes.mysql || '—').split('-')[0] },
  ].map((s) => `<div class="stat"><div class="label">${escapeHtml(s.label)}</div>
      <div class="value">${escapeHtml(s.value)}</div>
      ${s.pct !== undefined ? `<div class="bar"><span style="width:${Math.min(100, Math.max(0, s.pct)).toFixed(0)}%"></span></div>` : ''}
    </div>`).join('');

  $('projects').innerHTML = data.projects.map((p) => {
    const svc = p.service || {}, git = p.git || {}, tls = p.tls || {};
    const folder = p.path || p.document_root;
    return `<div class="card">
      <div class="card-head">
        <a href="${escapeHtml(p.url)}" target="_blank" rel="noopener">${escapeHtml(p.primary_domain)}</a>
        <span class="badge ${escapeHtml(p.type)}">${escapeHtml(p.type)}</span>
      </div>
      <div class="rows">
        ${row('Folder', folder ? `<code>${escapeHtml(folder)}</code>
          <button class="link" onclick="openFolder('${escapeHtml(folder)}')">open</button>` : null)}
        ${row('Runtime', runtimeText(p))}
        ${row('Database', databaseText(p.database))}
        ${row('Service', svc.unit ? `${stateDot(svc.state)}<code>${escapeHtml(svc.unit)}</code> <span class="sub">${escapeHtml(svc.state)}${svc.memory_bytes ? ' · ' + bytes(svc.memory_bytes) : ''}</span>` : null)}
        ${row('Disk', p.size_bytes !== null ? bytes(p.size_bytes) : null)}
        ${row('Owner', p.owner ? `<code>${escapeHtml(p.owner)}</code>` : null)}
        ${row('Domains', p.domains.map(escapeHtml).join(', '))}
        ${row('Git', git.commit ? `<code>${escapeHtml(git.commit)}</code> ${escapeHtml(git.branch || '')} <span class="sub">${ago(git.committed_at)}${git.dirty ? ' · uncommitted' : ''}</span>` : null)}
        ${row('TLS', tls.days_left !== undefined ? `expires in ${tls.days_left} days` : null)}
      </div>
    </div>`;
  }).join('');

  const notes = [];
  (data.unused_php_pools || []).forEach((p) => notes.push(
    `PHP-FPM pool <code>${escapeHtml(p.pool)}</code> (PHP ${escapeHtml(p.version)}) is running but no site routes to it.`));
  data.projects.forEach((p) => {
    if (p.tls && p.tls.days_left !== undefined && p.tls.days_left < 30) {
      notes.push(`Certificate for <code>${escapeHtml(p.primary_domain)}</code> expires in ${p.tls.days_left} days.`);
    }
    if (p.service && p.service.state && !['active', 'activating'].includes(p.service.state)) {
      notes.push(`Service <code>${escapeHtml(p.service.unit)}</code> for ${escapeHtml(p.primary_domain)} is ${escapeHtml(p.service.state)}.`);
    }
  });
  (data.databases || []).forEach((d) => {
    if (!data.projects.some((p) => p.database && p.database.name === d.name)) {
      notes.push(`Database <code>${escapeHtml(d.name)}</code> (${d.size_mb} MB) is not referenced by any site.`);
    }
  });
  if (data.updates && data.updates.security_count > 0) {
    notes.push(`${data.updates.security_count} security update${data.updates.security_count === 1 ? '' : 's'} available.`);
  }
  if (data.updates && data.updates.reboot_required) notes.push('A reboot is required to finish an earlier update.');
  if (data.ssh && data.ssh.password_authentication) notes.push('SSH accepts password authentication.');
  if (data.ssh && data.ssh.permit_root_login === 'yes') notes.push('SSH allows direct root login with a password.');
  (data.users || []).forEach((u) => {
    if (!u.system && u.can_login && u.password === 'none') {
      notes.push(`Account <code>${escapeHtml(u.name)}</code> can log in with no password set.`);
    }
    // A shell of nologin reads as "this account cannot be used", which is not
    // true if it is authenticating over SSH to forward ports.
    if (!u.can_login && u.last_login_via) {
      notes.push(`Account <code>${escapeHtml(u.name)}</code> has no login shell but authenticated over SSH `
        + `${ago(u.last_login)} from ${escapeHtml(u.last_login_from || 'an unknown address')}.`);
    }
  });
  if (r.disk_percent > 80) notes.push(`Disk is ${r.disk_percent}% full.`);

  $('notes').innerHTML = notes.length
    ? `<table>${notes.map((n) => `<tr><td>${n}</td></tr>`).join('')}</table>`
    : '<div class="sub">Nothing needs attention.</div>';

  const updates = data.updates || {};
  $('tab-updates-count').innerHTML = updates.count
    ? `<span class="count ${updates.security_count ? 'alert' : ''}">${updates.count}</span>` : '';
}

/* ---------- databases ---------- */

function renderDatabaseList() {
  const databases = (state.inventory && state.inventory.databases) || [];
  $('db-list').innerHTML = databases.length ? databases.map((d) => `
    <div class="list-item" aria-current="${d.name === state.db.database}" onclick="openDatabase('${escapeHtml(d.name)}')">
      <span class="name">${escapeHtml(d.name)}</span>
      <span class="meta">${d.tables} tbl · ${d.size_mb} MB</span>
    </div>`).join('') : '<div class="empty">No databases found.</div>';
}

async function openDatabase(name) {
  showTab('databases');
  state.db = { ...state.db, database: name, table: null, schema: null, page: null, offset: 0, sort: '' };
  renderDatabaseList();
  $('db-detail').innerHTML = '<div class="empty">Loading…</div>';

  try {
    const result = await api(`api/db/tables?database=${encodeURIComponent(name)}`);
    state.db.tables = result.tables || [];
    renderTableList();
  } catch (error) {
    $('db-detail').innerHTML = `<div class="banner bad">${escapeHtml(error.message)}</div>`;
  }
}

function renderTableList() {
  const { tables, database } = state.db;
  if (!tables.length) {
    $('db-detail').innerHTML = `<div class="empty">${escapeHtml(database)} has no tables.</div>`;
    return;
  }
  $('db-detail').innerHTML = `
    <div class="toolbar">
      <strong>${escapeHtml(database)}</strong>
      <span class="sub">${tables.length} tables</span>
      <div class="spacer"></div>
      <input type="search" id="table-filter" placeholder="Filter tables" oninput="filterTables()">
    </div>
    <table id="table-listing">
      <thead><tr><th>Table</th><th>Rows</th><th>Size</th><th>Engine</th></tr></thead>
      <tbody>${tables.map((t) => `
        <tr class="clickable" data-name="${escapeHtml(t.name)}" onclick="openTable('${escapeHtml(t.name)}')">
          <td><code>${escapeHtml(t.name)}</code>${t.comment ? `<div class="sub">${escapeHtml(t.comment)}</div>` : ''}</td>
          <td>${t.rows.toLocaleString()}${t.approximate ? '<span class="sub"> approx</span>' : ''}</td>
          <td>${t.size_mb ? t.size_mb + ' MB' : '—'}</td>
          <td class="sub">${escapeHtml(t.engine || 'sqlite')}</td>
        </tr>`).join('')}</tbody>
    </table>`;
}

function filterTables() {
  const term = $('table-filter').value.toLowerCase();
  document.querySelectorAll('#table-listing tbody tr').forEach((tr) => {
    tr.classList.toggle('hidden', !tr.dataset.name.toLowerCase().includes(term));
  });
}

async function openTable(name) {
  state.db.table = name;
  state.db.offset = 0;
  state.db.sort = '';
  await loadTable();
}

async function loadTable() {
  const { database, table, sort, dir, offset, limit } = state.db;
  $('db-detail').innerHTML = '<div class="empty">Loading…</div>';

  try {
    const query = new URLSearchParams({ database, table });
    state.db.schema = await api(`api/db/schema?${query}`);

    if (state.session.capabilities.data) {
      const rowQuery = new URLSearchParams({ database, table, limit, offset, dir });
      if (sort) rowQuery.set('sort', sort);
      state.db.page = await api(`api/db/rows?${rowQuery}`);
    }
    renderTable();
  } catch (error) {
    $('db-detail').innerHTML = `<div class="banner bad">${escapeHtml(error.message)}</div>
      <button onclick="openDatabase('${escapeHtml(database)}')">Back to tables</button>`;
  }
}

function renderTable() {
  const { schema, page, database, table, offset, limit } = state.db;
  const total = schema.rows || 0;

  const columns = `<h3>Columns</h3><table>
    <thead><tr><th>Column</th><th>Type</th><th>Null</th><th>Key</th><th>Default</th><th>Extra</th></tr></thead>
    <tbody>${schema.columns.map((c) => `<tr>
      <td><code>${escapeHtml(c.name)}</code>${c.masked ? ' <span class="badge">masked</span>' : ''}</td>
      <td class="sub">${escapeHtml(c.type)}</td>
      <td class="sub">${c.nullable ? 'yes' : 'no'}</td>
      <td class="sub">${escapeHtml(c.key || '')}</td>
      <td class="sub">${escapeHtml(c.default || '')}</td>
      <td class="sub">${escapeHtml(c.extra || '')}</td>
    </tr>`).join('')}</tbody></table>`;

  const indexes = schema.indexes.length ? `<h3>Indexes</h3><table>
    <thead><tr><th>Name</th><th>Columns</th><th>Unique</th><th>Type</th></tr></thead>
    <tbody>${schema.indexes.map((i) => `<tr>
      <td><code>${escapeHtml(i.name)}</code></td>
      <td class="sub">${i.columns.map(escapeHtml).join(', ')}</td>
      <td class="sub">${i.unique ? 'yes' : 'no'}</td>
      <td class="sub">${escapeHtml(i.type || '')}</td>
    </tr>`).join('')}</tbody></table>` : '';

  const keys = schema.foreign_keys.length ? `<h3>Relationships</h3><table>
    <thead><tr><th>Column</th><th>References</th><th>Constraint</th></tr></thead>
    <tbody>${schema.foreign_keys.map((k) => `<tr>
      <td><code>${escapeHtml(k.column)}</code></td>
      <td><code>${escapeHtml(k.referenced_table)}.${escapeHtml(k.referenced_column)}</code></td>
      <td class="sub">${escapeHtml(k.name)}</td>
    </tr>`).join('')}</tbody></table>` : '';

  let data;
  if (!state.session.capabilities.data) {
    data = `<div class="banner info">Row data is switched off. Restart the service with
      <code>-allow data</code> to read rows.</div>`;
  } else if (!page || !page.rows.length) {
    data = '<div class="empty">No rows on this page.</div>';
  } else {
    const shown = `${offset + 1}–${offset + page.rows.length} of ${total.toLocaleString()}${schema.approximate ? ' (approx)' : ''}`;
    data = `<div class="toolbar">
        <span class="sub">${escapeHtml(shown)}</span>
        <div class="spacer"></div>
        <button onclick="pageBy(-1)" ${offset === 0 ? 'disabled' : ''}>Previous</button>
        <button onclick="pageBy(1)" ${page.rows.length < limit ? 'disabled' : ''}>Next</button>
      </div>
      <div class="data"><table>
        <thead><tr>${page.columns.map((c, i) => `<th onclick="sortBy('${escapeHtml(c)}')">
          ${escapeHtml(c)}${state.db.sort === c ? (state.db.dir === 'asc' ? ' ▲' : ' ▼') : ''}
          ${page.masked[i] ? ' <span class="sub">masked</span>' : ''}</th>`).join('')}</tr></thead>
        <tbody>${page.rows.map((cells) => `<tr>${cells.map((cell, i) => {
          if (cell === null) return '<td class="null">null</td>';
          if (page.masked[i]) return `<td class="masked">${escapeHtml(cell)}</td>`;
          return `<td title="${escapeHtml(cell)}">${escapeHtml(cell)}</td>`;
        }).join('')}</tr>`).join('')}</tbody>
      </table></div>`;
  }

  $('db-detail').innerHTML = `
    <div class="toolbar">
      <button onclick="openDatabase('${escapeHtml(database)}')">← Tables</button>
      <strong><code>${escapeHtml(database)}.${escapeHtml(table)}</code></strong>
      <span class="sub">${total.toLocaleString()} rows</span>
    </div>
    ${data}${columns}${indexes}${keys}`;
}

function pageBy(direction) {
  state.db.offset = Math.max(0, state.db.offset + direction * state.db.limit);
  loadTable();
}

function sortBy(column) {
  if (state.db.sort === column) {
    state.db.dir = state.db.dir === 'asc' ? 'desc' : 'asc';
  } else {
    state.db.sort = column;
    state.db.dir = 'asc';
  }
  state.db.offset = 0;
  loadTable();
}

/* ---------- files ---------- */

async function openFolder(path) {
  showTab('files');
  state.files.file = null;
  $('file-view').innerHTML = '';

  try {
    state.files.listing = await api(`api/files?path=${encodeURIComponent(path || '')}`);
    state.files.path = state.files.listing.path;
    renderListing();
  } catch (error) {
    $('file-listing').innerHTML = `<div class="banner bad">${escapeHtml(error.message)}</div>`;
  }
}

function renderListing() {
  const listing = state.files.listing;
  const parts = listing.path.split('/').filter(Boolean);

  let accumulated = '';
  const crumbs = ['<button onclick="openFolder(\'/\')">/</button>'].concat(parts.map((part) => {
    accumulated += '/' + part;
    return `<span>/</span><button onclick="openFolder('${escapeHtml(accumulated)}')">${escapeHtml(part)}</button>`;
  })).join('');

  $('file-crumbs').innerHTML = crumbs;
  $('file-listing').innerHTML = `<table>
    <thead><tr><th>Name</th><th>Size</th><th>Owner</th><th>Mode</th><th>Modified</th></tr></thead>
    <tbody>
      ${listing.parent ? `<tr class="clickable" onclick="openFolder('${escapeHtml(listing.parent)}')">
        <td colspan="5">..</td></tr>` : ''}
      ${listing.entries.map((e) => `<tr class="clickable" onclick="${e.is_dir
        ? `openFolder('${escapeHtml(e.path)}')`
        : `openFile('${escapeHtml(e.path)}')`}">
        <td>${e.is_dir ? '<span class="sub">dir</span> ' : ''}<code>${escapeHtml(e.name)}</code>
          ${e.symlink_to ? `<span class="sub"> → ${escapeHtml(e.symlink_to)}</span>` : ''}</td>
        <td class="sub">${e.is_dir ? '—' : bytes(e.size)}</td>
        <td class="sub">${escapeHtml(e.owner)}:${escapeHtml(e.group)}</td>
        <td class="sub"><code>${escapeHtml(e.mode)}</code></td>
        <td class="sub">${ago(e.modified_at)}</td>
      </tr>`).join('')}
    </tbody></table>
    ${listing.entries.length ? '' : '<div class="empty">This folder is empty.</div>'}`;
}

async function openFile(path) {
  if (!state.session.capabilities.files) {
    $('file-view').innerHTML = `<div class="banner info">Reading file contents is switched off.
      Restart the service with <code>-allow files</code> to enable it.</div>`;
    return;
  }
  $('file-view').innerHTML = '<div class="empty">Loading…</div>';

  try {
    const file = await api(`api/files/content?path=${encodeURIComponent(path)}`);
    state.files.file = file;
    $('file-view').innerHTML = `
      <div class="toolbar">
        <strong><code>${escapeHtml(file.path)}</code></strong>
        <span class="sub">${bytes(file.size)} · ${escapeHtml(file.owner)} · ${escapeHtml(file.mode)}</span>
        <div class="spacer"></div>
        <button onclick="state.files.file=null;document.getElementById('file-view').innerHTML=''">Close</button>
      </div>
      ${file.redacted ? '<div class="banner warn">Values that look like credentials have been replaced with dots.</div>' : ''}
      ${file.truncated ? '<div class="banner warn">Only the first part of this file is shown.</div>' : ''}
      <pre>${escapeHtml(file.content)}</pre>`;
  } catch (error) {
    $('file-view').innerHTML = `<div class="banner bad">${escapeHtml(error.message)}</div>`;
  }
}

/* ---------- accounts ---------- */

function renderAccounts() {
  const data = state.inventory;
  if (!data) return;

  const users = data.users || [];
  const people = users.filter((u) => !u.system);
  const service = users.filter((u) => u.system);

  const table = (list) => `<table>
    <thead><tr><th>Account</th><th>Shell</th><th>Password</th><th>SSH keys</th><th>Groups</th><th>Last login</th></tr></thead>
    <tbody>${list.map((u) => `<tr>
      <td><code>${escapeHtml(u.name)}</code> <span class="sub">${u.uid}</span>
        ${u.sudo ? ' <span class="badge sudo">sudo</span>' : ''}
        ${u.comment ? `<div class="sub">${escapeHtml(u.comment)}</div>` : ''}</td>
      <td class="sub">${u.can_login ? `<code>${escapeHtml(u.shell)}</code>` : '<span class="sub">no login</span>'}</td>
      <td>${u.password === 'set' ? '<span class="dot warn"></span>set'
        : u.password === 'locked' ? '<span class="dot ok"></span>locked'
        : u.password === 'none' ? '<span class="dot bad"></span>none' : '<span class="sub">unknown</span>'}</td>
      <td>${u.ssh_keys.length
        ? u.ssh_keys.map((k) => `<code>${escapeHtml(k.fingerprint)}</code> <span class="sub">${escapeHtml(k.type || '')} ${escapeHtml(k.comment || '')}</span>`).join('<br>')
        : '<span class="sub">none</span>'}</td>
      <td class="sub">${u.groups.map(escapeHtml).join(', ')}</td>
      <td class="sub">${u.last_login
        ? `${ago(u.last_login)}${u.last_login_from ? `<div>from ${escapeHtml(u.last_login_from)}${u.last_login_via ? ' via ' + escapeHtml(u.last_login_via) : ''}</div>` : ''}`
        : 'never'}</td>
    </tr>`).join('')}</tbody></table>`;

  const ssh = data.ssh;
  const sshPanel = ssh ? `<h3>SSH policy</h3><div class="card"><div class="rows">
    ${row('Port', ssh.ports.map(escapeHtml).join(', '))}
    ${row('Root login', `<code>${escapeHtml(ssh.permit_root_login)}</code>`)}
    ${row('Passwords', ssh.password_authentication
      ? '<span class="dot warn"></span>accepted' : '<span class="dot ok"></span>refused, keys only')}
    ${row('Public keys', ssh.pubkey_authentication ? 'accepted' : 'refused')}
    ${row('Empty passwords', ssh.permit_empty_passwords ? '<span class="dot bad"></span>allowed' : 'refused')}
    ${row('Allowed users', ssh.allow_users.length ? ssh.allow_users.map(escapeHtml).join(', ') : '<span class="sub">everyone who can log in</span>')}
    ${row('Allowed groups', ssh.allow_groups.length ? ssh.allow_groups.map(escapeHtml).join(', ') : '')}
  </div></div>` : '';

  const dbAccounts = (data.database_users || []).filter((u) => !u.system_account);
  const hidden = (data.database_users || []).length - dbAccounts.length;

  $('accounts').innerHTML = `
    ${sshPanel}
    <h3>People and service accounts</h3>${people.length ? table(people) : '<div class="sub">None.</div>'}
    <h3>Database accounts</h3>${dbAccounts.length ? `<table>
      <thead><tr><th>Account</th><th>Auth method</th><th>Status</th><th>Database access</th><th>Server-wide</th></tr></thead>
      <tbody>${dbAccounts.map((u) => `<tr>
        <td><code>${escapeHtml(u.user)}@${escapeHtml(u.host)}</code></td>
        <td class="sub">${escapeHtml(u.auth_plugin)}</td>
        <td>${u.locked ? '<span class="dot bad"></span>locked'
          : u.password_expired ? '<span class="dot warn"></span>password expired'
          : '<span class="dot ok"></span>active'}</td>
        <td>${(u.databases || []).length
          ? u.databases.map((g) => `<code>${escapeHtml(g.database)}</code> <span class="sub">${escapeHtml(g.level)}</span>`).join('<br>')
          : '<span class="sub">none</span>'}</td>
        <td class="sub">${(u.global_privileges || []).length ? escapeHtml(u.global_privileges.join(', ')) : '—'}</td>
      </tr>`).join('')}</tbody></table>
      ${hidden ? `<div class="sub" style="margin-top:8px">${hidden} built-in system accounts hidden.</div>` : ''}`
      : '<div class="sub">No database accounts found.</div>'}
    <h3>System accounts <span class="sub">(${service.length}, cannot log in unless marked otherwise)</span></h3>
    ${table(service)}`;
}

/* ---------- updates ---------- */

function renderUpdates() {
  const updates = (state.inventory && state.inventory.updates) || null;
  if (!updates) {
    $('updates').innerHTML = '<div class="empty">Package information is unavailable on this server.</div>';
    return;
  }

  const canApply = state.session.capabilities.updates;
  const security = updates.packages.filter((p) => p.security);

  const banners = [
    updates.reboot_required ? `<div class="banner warn">A reboot is required to finish an earlier update.
      ${updates.reboot_reasons.length ? 'Waiting on: ' + updates.reboot_reasons.map(escapeHtml).join(', ') : ''}</div>` : '',
    updates.would_remove.length ? `<div class="banner bad">A full upgrade would remove:
      ${updates.would_remove.map(escapeHtml).join(', ')}. Constellation refuses this unless you confirm it.</div>` : '',
    updates.held_back ? '<div class="banner info">Some packages are held back and need a full upgrade to move.</div>' : '',
    canApply ? '' : `<div class="banner info">Applying updates is switched off. Restart the service with
      <code>-allow updates</code> to enable the buttons below.</div>`,
  ].join('');

  if (!updates.count) {
    $('updates').innerHTML = `${banners}
      <div class="toolbar">
        <button onclick="runUpdate('refresh')" ${canApply ? '' : 'disabled'}>Check for updates</button>
        <span class="sub">Last checked ${ago(updates.last_checked)}</span>
      </div>
      <div class="empty">Everything is up to date.</div>
      <div id="job-output"></div>`;
    return;
  }

  $('updates').innerHTML = `${banners}
    <div class="toolbar">
      <strong>${updates.count} update${updates.count === 1 ? '' : 's'}</strong>
      ${security.length ? `<span class="badge security">${security.length} security</span>` : ''}
      <span class="sub">unattended upgrades ${updates.unattended_upgrades ? 'on' : 'off'} ·
        last checked ${ago(updates.last_checked)}</span>
      <div class="spacer"></div>
      <button onclick="runUpdate('refresh')" ${canApply ? '' : 'disabled'}>Check for updates</button>
      <button class="primary" onclick="applySecurity()" ${canApply && security.length ? '' : 'disabled'}>
        Install ${security.length} security update${security.length === 1 ? '' : 's'}</button>
      <button onclick="applySelected()" ${canApply ? '' : 'disabled'} id="apply-selected">Install selected</button>
    </div>
    <table>
      <thead><tr>
        <th><input type="checkbox" onchange="toggleAll(this.checked)"></th>
        <th>Package</th><th>Installed</th><th>Available</th><th>From</th>
      </tr></thead>
      <tbody>${updates.packages.map((p) => `<tr>
        <td><input type="checkbox" value="${escapeHtml(p.name)}" onchange="toggleOne(this)"
          ${state.updates.selected.has(p.name) ? 'checked' : ''} ${canApply ? '' : 'disabled'}></td>
        <td><code>${escapeHtml(p.name)}</code>${p.security ? ' <span class="badge security">security</span>' : ''}</td>
        <td class="sub">${escapeHtml(p.current)}</td>
        <td>${escapeHtml(p.latest)}</td>
        <td class="sub">${escapeHtml(p.origin || '')}</td>
      </tr>`).join('')}</tbody>
    </table>
    <div id="job-output"></div>`;
}

function toggleAll(checked) {
  document.querySelectorAll('#updates tbody input[type=checkbox]').forEach((box) => {
    box.checked = checked;
    toggleOne(box);
  });
}

function toggleOne(box) {
  if (box.checked) state.updates.selected.add(box.value);
  else state.updates.selected.delete(box.value);
}

function applySecurity() {
  const security = state.inventory.updates.packages.filter((p) => p.security).map((p) => p.name);
  runUpdate('security', security);
}

function applySelected() {
  const selected = [...state.updates.selected];
  if (!selected.length) {
    alert('Select at least one package first.');
    return;
  }
  runUpdate('packages', selected);
}

async function runUpdate(kind, packages = [], allowRemovals = false) {
  const what = kind === 'refresh' ? 'refresh the package list'
    : `install ${packages.length} package${packages.length === 1 ? '' : 's'}`;
  if (!confirm(`Constellation will ${what} on this server. Continue?`)) return;

  try {
    const job = await api('api/updates/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind, packages, allow_removals: allowRemovals }),
    });
    state.updates.job = job;
    pollJob(job.id, kind, packages);
  } catch (error) {
    $('job-output').innerHTML = `<div class="banner bad">${escapeHtml(error.message)}</div>`;
  }
}

async function pollJob(id, kind, packages) {
  clearInterval(state.updates.poll);

  const tick = async () => {
    try {
      const job = await api(`api/updates/jobs?id=${encodeURIComponent(id)}`);
      renderJob(job, kind, packages);
      if (job.state !== 'running') {
        clearInterval(state.updates.poll);
        state.updates.selected.clear();
        load();
      }
    } catch (error) {
      clearInterval(state.updates.poll);
      $('job-output').innerHTML = `<div class="banner bad">${escapeHtml(error.message)}</div>`;
    }
  };

  await tick();
  state.updates.poll = setInterval(tick, 2000);
}

function renderJob(job, kind, packages) {
  const removalRefusal = job.error && job.error.includes('would remove installed packages');
  const banner = job.state === 'running' ? '<div class="banner info">Running…</div>'
    : job.state === 'succeeded' ? '<div class="banner">Finished.</div>'
    : `<div class="banner bad">${escapeHtml(job.error || 'Failed.')}</div>`;

  const confirmRemovals = removalRefusal
    ? `<div class="toolbar"><button class="danger"
        onclick="runUpdate('${escapeHtml(kind)}', ${JSON.stringify(packages).replace(/"/g, '&quot;')}, true)">
        Run it anyway and remove those packages</button></div>`
    : '';

  $('job-output').innerHTML = `<h3>${escapeHtml(job.command)}</h3>${banner}${confirmRemovals}
    <pre id="job-log">${escapeHtml(job.output || '')}</pre>`;

  const log = $('job-log');
  if (log) log.scrollTop = log.scrollHeight;
}

/* ---------- boot ---------- */

async function load() {
  try {
    state.inventory = await api('api/inventory');
    renderOverview(state.inventory);
    if (state.tab === 'accounts') renderAccounts();
    if (state.tab === 'updates' && !state.updates.job) renderUpdates();
    if (state.tab === 'databases' && !state.db.database) renderDatabaseList();
  } catch (error) {
    $('hostmeta').textContent = `Could not load inventory: ${error.message}`;
  }
}

async function boot() {
  try {
    state.session = await api('api/session');
  } catch (error) {
    // An older build without the session route still serves the inventory.
  }
  if (state.session.auth && state.session.auth.authenticated) {
    $('actor').textContent = state.session.auth.email;
    $('actor').classList.remove('hidden');
    $('logout').classList.remove('hidden');
  }
  document.querySelectorAll('nav button').forEach((button) => {
    button.addEventListener('click', () => showTab(button.dataset.tab));
  });
  $('refresh').addEventListener('click', load);
  $('logout').addEventListener('click', async () => {
    try {
      await api('auth/logout', { method: 'POST' });
      window.location.href = 'auth/signed-out';
    } catch (error) {
      $('hostmeta').textContent = `Could not sign out: ${error.message}`;
    }
  });

  await load();
  showTab('overview');
  setInterval(() => { if (!state.updates.poll) load(); }, 60000);
}

boot();
