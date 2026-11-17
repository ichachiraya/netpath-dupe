/* pathprobe UI, Targets page: list, add, edit, turn on/off.
   Uses globals from app.js ($, esc, api, state, loadTargets, openRuns,
   targetLabel) and the icons from draw.js. Writes need the server to be
   started with --allow-edits; otherwise the page is read-only. */

const TargetsPage = (() => {
  // Run cost: the last run's measured time if known; else a guess from
  // the mode (Quick: ~8 flows x 3.3 s if the destination answers, about
  // its 60 s budget if not; fixed: ~10 s / ~100 s as in the old logs).
  function est(t) {
    const lr = t.last_run;
    if (lr && lr.duration_s != null) return lr.duration_s;
    const down = lr && lr.status === 'loss';
    if ((t.mode || 'quick') !== 'fixed') return down ? 65 : 27;  // Full runs Quick between discoveries
    const n = t.flows || 3;  // fixed: ~2.5 s per flow if it answers, ~33 s if not
    return n * (down ? 33 : 2.5);
  }
  const capOf = t => t.max_flows || info().default_max_flows || 16;
  let editing = null;      // id of the target in the form, or null = adding
  let justAdded = null;
  let wired = false;

  const info = () => state.targetsInfo || { targets: [], editable: false, default_interval_s: 300, max_enabled: 50 };
  const managed = () => info().targets.filter(t => t.managed);
  const defInt = () => info().default_interval_s;

  const send = apiSend;
  // Which delete is waiting for "Delete / Keep": 't<id>' for a target,
  // 'u<host:port>' for a host that only has runs; null = none.
  let confirming = null;

  // Ask before deleting, in place of the row's buttons.
  function confirmBox(cell, question, onYes) {
    cell.innerHTML = `<span class="confirm">${question} <button type="button" class="linkbtn danger yes">Delete</button> <button type="button" class="linkbtn no">Keep</button></span>`;
    cell.querySelector('.no').addEventListener('click', () => { confirming = null; render(); });
    cell.querySelector('.yes').addEventListener('click', async e => {
      e.currentTarget.disabled = true;
      try {
        $('t-msg').textContent = await onYes();
      } catch (err) {
        $('t-msg').textContent = `Couldn't delete: ${err.message}`;
      }
      confirming = null;
      await reload();
    });
    cell.querySelector('.no').focus();
  }

  function every(t) {
    const s = t.interval_s || defInt();
    const txt = s < 3600 ? `${Math.round(s / 60)} min` : `${+(s / 3600).toFixed(1)} h`;
    const mode = t.mode || 'quick';
    const how = !t.managed ? '' : `<span class="t-sub">${mode === 'quick' ? `Quick · up to ${capOf(t)} flows` : mode === 'fixed' ? `Fixed · ${t.flows} flows` : 'Full discovery · daily'}</span>`;
    return (t.interval_s ? txt : `${txt} <span class="t-sub" style="display:inline">default</span>`) + how;
  }

  function renderLoad() {
    const on = managed().filter(t => t.enabled);
    const busy = on.reduce((a, t) => a + est(t) / (t.interval_s || defInt()), 0);
    const pct = Math.round(busy * 100);
    const cls = busy > 1 ? 'loss' : busy > .7 ? 'warn' : '';
    const dueIn = t => t.last_run ? (new Date(t.last_run.started_at).getTime() + (t.interval_s || defInt()) * 1000 - Date.now()) / 1000 : 0;
    const next = on.slice().sort((a, b) => dueIn(a) - dueIn(b))[0];
    const when = t => !t.last_run ? 'now' : dueIn(t) < 60 ? 'within a minute' : `in about ${Math.round(dueIn(t) / 60)} min`;
    const nextTxt = next ? ` · next: <b>${esc(next.name || next.host)}</b> ${when(next)}` : '';
    const quiet = schedulerQuiet();
    $('load').innerHTML = `
      <div class="load-top">
        <h1>${on.length} target${on.length === 1 ? '' : 's'} running</h1>
        <span class="facts">probe busy about <b>${pct}%</b> of the time · one run at a time${nextTxt}</span>
      </div>
      <div class="meter ${cls}" role="img" aria-label="Probe busy about ${pct}% of the time"><i style="width:${Math.min(100, pct)}%"></i></div>
      ${busy > 1
        ? `<p class="banner">Targets can't all run on time: they need about ${pct}% of the probe's time, so runs will start late. Turn off unreachable targets, give some a longer interval, or lower their flow cap.</p>`
        : quiet ? `<p class="banner">${esc(quiet)} ${QUIET_HELP}</p>`
        : `<p class="load-note">From each target's last run time (Quick runs take about 30 s when the destination answers, up to about a minute when not). Over 100% means runs start late.</p>`}`;
  }

  const discoveryActive = t => t.discovery && ['queued', 'running'].includes(t.discovery.status);
  // One line about the target's latest full discovery, if it had one.
  function discoveryLine(t) {
    const d = t.discovery;
    if (!d) return '';
    let txt;
    if (d.status === 'queued') {
      const waiting = (Date.now() - new Date(d.requested_at)) / 1000 > 120;
      txt = waiting ? 'Full discovery queued · waiting for pathprobe-discovery (is it running?)' : 'Full discovery queued';
    } else if (d.status === 'running') txt = `Full discovery running · started ${ago(d.started_at)}`;
    else if (d.status === 'done') txt = `Full discovery ${ago(d.finished_at)} · ${esc(d.message || 'done')}${t.port_map_size ? ` · ${t.port_map_size} ports cover every path` : ''}`;
    else txt = `Full discovery failed: ${esc(d.message || 'unknown error')}`;
    // The newest discovery that has a run: this one if done, else an older one.
    const run = t.latest_discovery_run;
    if (run) txt += ` · <button type="button" class="linkbtn open-disc" title="Run #${run.id}, ${esc(ago(run.started_at))}">${d.status === 'done' && d.run_id === run.id ? 'Open it' : 'Open the last one'}</button>`;
    return `<span class="t-sub disc-${d.status}">${txt}</span>`;
  }

  function cellBud(td, t) {
    const svg = el('svg', { viewBox: '0 0 16 26', class: 'mini-bud', 'aria-hidden': 'true' }, td);
    const sd = (t.id || 0) + t.port;
    if (t.managed && !t.enabled) bud(svg, 8, 8, 'off', .8, sd + 300);
    else if (!t.last_run) seed(svg, 8, 11, .55, sd + 400);
    else bud(svg, 8, 8, t.last_run.status, .8, sd + 300);
  }

  function row(t) {
    const ro = !info().editable;
    const tr = document.createElement('tr');
    if (!t.enabled) tr.className = 'off';
    if (justAdded === t.id) tr.classList.add('new-row');
    if (editing === t.id) tr.classList.add('editing');
    const addr = `${esc(t.host)}:${t.port}`;
    const name = t.name ? `<span class="t-name">${esc(t.name)}</span><span class="t-sub">${addr}</span>` : `<span class="t-host">${addr}</span>`;
    let last;
    const lr = t.last_run;
    if (!t.enabled) last = `<span class="st off">turned off${lr ? ` · last run ${ago(lr.started_at)}` : ''}</span>`;
    else if (!lr) last = `<span class="st new">Nothing planted yet · ${schedulerQuiet() ? 'waiting for the scheduler' : 'first run starting now'}</span>`;
    else last = `<span class="st ${lr.status}">${esc(lr.label)}</span> · ${ago(lr.started_at)}${lr.dst && lr.dst !== t.host ? `<span class="t-sub">reached ${esc(lr.dst)}</span>` : ''}${lr.backed_off ? '<span class="t-sub">backed off: 2 flows, longer interval</span>' : ''}`;
    last += discoveryLine(t);
    tr.innerHTML = `<td></td><td>${name}</td><td>${every(t)}</td><td>${last}</td>
      <td><button type="button" class="switch" role="switch" aria-checked="${t.enabled}" aria-label="Run ${esc(t.name || t.host)}" ${ro ? 'disabled' : ''}></button></td>
      <td><button type="button" class="linkbtn edit" ${ro ? 'disabled' : ''}>Edit</button> <button type="button" class="linkbtn runs" ${lr || t.enabled ? '' : 'disabled'}>Runs</button> <button type="button" class="linkbtn disc" ${ro || !t.enabled || discoveryActive(t) ? 'disabled' : ''} title="Run a full discovery (MDA-Lite) of this target now">Discover</button> <button type="button" class="linkbtn danger del" ${ro ? 'disabled' : ''}>Delete</button></td>`;
    cellBud(tr.children[0], t);
    if (confirming === `t${t.id}`) {
      confirmBox(tr.children[5], `Delete ${esc(t.name || t.host)} and all its runs? ${t.enabled ? 'To keep its history, turn it off instead. ' : ''}This can't be undone.`, async () => {
        const out = await send('DELETE', `/v1/targets/${t.id}`);
        if (editing === t.id) stopEdit();
        return `Deleted ${t.name || t.host}:${t.port} and ${plural(out.deleted_runs, 'run')}.`;
      });
      return tr;
    }
    tr.querySelector('.del').addEventListener('click', () => { confirming = `t${t.id}`; $('t-msg').textContent = ''; render(); });
    const openDisc = tr.querySelector('.open-disc');
    if (openDisc) openDisc.addEventListener('click', () => openRuns(t, t.latest_discovery_run.id));
    tr.querySelector('.disc').addEventListener('click', async e => {
      e.currentTarget.disabled = true;
      try {
        await send('POST', `/v1/targets/${t.id}/discover`, {});
        $('t-msg').textContent = `Full discovery of ${t.name || t.host}:${t.port} queued. It takes a few minutes; the result shows up as a run.`;
      } catch (err) { $('t-msg').textContent = `Couldn't queue a discovery: ${err.message}`; }
      await reload();
    });
    tr.querySelector('.switch').addEventListener('click', async e => {
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        await send('PATCH', `/v1/targets/${t.id}`, { enabled: !t.enabled });
        if (t.enabled && editing === t.id) stopEdit();
        await reload();
      } catch (err) {
        btn.disabled = false;
        $('f-ok').textContent = '';
        alertMsg(err.message);
      }
    });
    tr.querySelector('.edit').addEventListener('click', () => startEdit(t));
    tr.querySelector('.runs').addEventListener('click', () => openRuns(t));
    return tr;
  }

  // Errors that don't belong to a form field (e.g. turning on target #51).
  function alertMsg(text) { $('m-host').textContent = text; }

  // Hosts with runs that aren't targets (any more): add again, or delete their runs.
  function unmanagedRows(tb, list) {
    if (!list.length) return;
    tb.insertAdjacentHTML('beforeend', `<tr><td></td><td colspan="5" class="st off">Also have runs, but aren't targets any more. Add one again to probe it.</td></tr>`);
    for (const t of list) {
      const key = `u${t.host}:${t.port}`;
      const tr = document.createElement('tr');
      tr.className = 'off';
      tr.innerHTML = `<td></td><td><span class="t-host">${esc(`${t.host}:${t.port}`)}</span></td><td></td>
        <td>${t.last_run ? `last run ${ago(t.last_run.started_at)}` : ''}</td><td></td>
        <td><button type="button" class="linkbtn runs">Runs</button> <button type="button" class="linkbtn danger del" ${info().editable ? '' : 'disabled'}>Delete runs</button></td>`;
      tb.appendChild(tr);
      if (confirming === key) {
        confirmBox(tr.children[5], `Delete every run of ${esc(`${t.host}:${t.port}`)}? This can't be undone.`, async () => {
          const out = await send('DELETE', `/v1/runs?host=${encodeURIComponent(t.host)}&port=${t.port}`);
          return `Deleted ${plural(out.deleted_runs, 'run')} of ${t.host}:${t.port}.`;
        });
        continue;
      }
      tr.querySelector('.runs').addEventListener('click', () => openRuns(t));
      tr.querySelector('.del').addEventListener('click', () => { confirming = key; $('t-msg').textContent = ''; render(); });
    }
  }

  function render() {
    const head = '<thead><tr><th></th><th>Target</th><th>Every</th><th>Last run</th><th>On</th><th></th></tr></thead>';
    const m = managed(), on = m.filter(t => t.enabled), off = m.filter(t => !t.enabled);
    const unmanaged = info().targets.filter(t => !t.managed);
    for (const [id, list] of [['tbl', on], ['tbl-off', off]]) {
      const tbl = $(id);
      tbl.innerHTML = head + '<tbody></tbody>';
      const tb = tbl.querySelector('tbody');
      list.forEach(t => tb.appendChild(row(t)));
      if (id === 'tbl' && !list.length) tb.innerHTML = `<tr><td></td><td colspan="5" class="st new">No targets yet.${info().editable ? ' Add one with the form.' : ''}</td></tr>`;
      if (id === 'tbl') unmanagedRows(tb, unmanaged);
    }
    $('off-h').hidden = $('tbl-off').hidden = !off.length;
    $('count').textContent = `${on.length} on${off.length ? ` · ${off.length} off` : ''} · max ${info().max_enabled}`;
    renderLoad();
    const ro = !info().editable;
    $('ro-note').hidden = !ro;
    $('form').querySelectorAll('input, select, button').forEach(x => { x.disabled = ro; });
    renderModes();
    justAdded = null;
  }

  function showErrs(err) {
    for (const k of ['host', 'port']) { $(`m-${k}`).textContent = ''; $(`f-${k}`).setAttribute('aria-invalid', 'false'); }
    $('m-mode').textContent = '';
    if (!err) return;
    if (['mode', 'max_flows', 'flows'].includes(err.field)) { $('m-mode').textContent = err.message; return; }
    const field = err.field === 'port' ? 'port' : 'host';  // interval/name errors shown under host too
    $(`m-${field}`).textContent = err.message;
    $(`f-${field}`).setAttribute('aria-invalid', 'true');
    $(`f-${field}`).focus();
  }

  function startEdit(t) {
    editing = t.id;
    $('form-title').textContent = 'Edit target';
    $('f-submit').textContent = 'Save changes';
    $('f-cancel').hidden = false;
    $('f-host').value = t.host; $('f-port').value = t.port; $('f-name').value = t.name || '';
    setInterval_(t.interval_s);
    setMode(t.mode || 'quick', t.max_flows, t.flows);
    $('f-ok').textContent = '';
    showErrs(null);
    render();
    $('f-host').focus();
  }
  function stopEdit() {
    editing = null;
    $('form-title').textContent = 'Add target';
    $('f-submit').textContent = 'Add target';
    $('f-cancel').hidden = true;
    $('form').reset();
    $('f-port').value = '443';
    setInterval_(null);
    setMode('quick', null, null);
    showErrs(null);
  }
  // The interval <select>: default option label follows the server's default.
  function setInterval_(value) {
    const sel = $('f-int');
    const def = sel.querySelector('option[value=""]');
    def.textContent = `${Math.round(defInt() / 60)} min (default)`;
    const v = value ? String(value) : '';
    if (v && !sel.querySelector(`option[value="${v}"]`)) {
      const o = document.createElement('option');
      o.value = v; o.textContent = `${Math.round(value / 60)} min`;
      sel.appendChild(o);
    }
    sel.value = v;
  }

  function setMode(mode, maxFlows, flows) {
    const r = $('form').querySelector(`input[name="mode"][value="${mode}"]`);
    if (r) r.checked = true;
    $('f-flows').value = flows || 16;
    const sel = $('f-cap'), v = maxFlows ? String(maxFlows) : '';
    if (v && !sel.querySelector(`option[value="${v}"]`)) {
      const o = document.createElement('option');
      o.value = v; o.textContent = v;
      sel.appendChild(o);
    }
    sel.value = v;
  }
  // Modes not built yet are shown, but can't be picked.
  function renderModes() {
    const ok = info().modes || ['quick'];
    $('form').querySelectorAll('input[name="mode"]').forEach(r => {
      const on = ok.includes(r.value);
      r.disabled = !on || !info().editable;
      r.closest('.mode').classList.toggle('unavailable', !on);
    });
    $('form').querySelectorAll('.tag.soon').forEach(tag => { tag.hidden = ok.includes(tag.dataset.mode); });
  }

  async function submit(e) {
    e.preventDefault();
    const body = {
      host: $('f-host').value, port: $('f-port').value,
      name: $('f-name').value, interval_s: $('f-int').value ? Number($('f-int').value) : null,
      mode: ($('form').querySelector('input[name="mode"]:checked') || {}).value || 'quick',
      max_flows: $('f-cap').value ? Number($('f-cap').value) : null,
    };
    if (body.mode === 'fixed') body.flows = $('f-flows').value;
    $('f-submit').disabled = true;
    try {
      if (editing !== null) {
        const before = managed().find(t => t.id === editing);
        const saved = await send('PATCH', `/v1/targets/${editing}`, body);
        const moved = before && (before.host !== saved.host || before.port !== saved.port);
        stopEdit();
        $('f-ok').textContent = moved
          ? `Saved. ${saved.host}:${saved.port} runs right away; runs of the old address stay viewable.`
          : 'Saved.';
      } else {
        const saved = await send('POST', '/v1/targets', body);
        justAdded = saved.id;
        stopEdit();
        const how = saved.mode === 'fixed' ? `${saved.flows} flows` : saved.mode === 'full' ? 'Quick now, full discovery queued' : `Quick, up to ${capOf(saved)} flows`;
        $('f-ok').textContent = `Added ${saved.host}:${saved.port}. It runs right away (${how}), then every ${Math.round((saved.interval_s || defInt()) / 60)} min.`;
      }
      await reload();
    } catch (err) {
      $('f-ok').textContent = '';
      showErrs(err);
    } finally {
      $('f-submit').disabled = !info().editable;
    }
  }

  let quick = null;
  async function reload() {
    await loadTargets();
    render();
    // A target waiting for its first run: check again in 5 s, so its
    // result shows up as soon as it exists rather than a minute later.
    clearTimeout(quick);
    if (managed().some(t => (t.enabled && !t.last_run) || discoveryActive(t)) && location.hash === '#targets') {
      quick = setTimeout(() => TargetsPage.refresh(), 5000);
    }
  }

  function wire() {
    if (wired) return;
    wired = true;
    $('form').addEventListener('submit', submit);
    $('f-cancel').addEventListener('click', () => { stopEdit(); render(); });
    for (const k of ['host', 'port']) $(`f-${k}`).addEventListener('input', () => { $(`m-${k}`).textContent = ''; $(`f-${k}`).setAttribute('aria-invalid', 'false'); });
    setInterval_(null);
    // Typing a number into a mode's field picks that mode.
    const pick = mode => () => { const r = $('form').querySelector(`input[name="mode"][value="${mode}"]`); if (r && !r.disabled) r.checked = true; };
    $('f-flows').addEventListener('focus', pick('fixed'));
    $('f-cap').addEventListener('focus', pick('quick'));
  }

  return {
    async show() {
      wire();
      try { await reload(); } catch (e) { $('load').innerHTML = `<p class="banner">Couldn't load targets: ${esc(e.message)}.</p>`; }
    },
    async refresh() {
      // Don't redraw under someone typing in the form.
      if (document.activeElement && $('form').contains(document.activeElement)) return;
      try { await reload(); } catch (e) { /* keep what's shown */ }
    },
  };
})();

init();
