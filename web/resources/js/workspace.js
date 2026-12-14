// Investigation workspace. Ported from the harness's local dashboard (src/harness/web/app.js):
// same views and behaviour, but records now come from Laravel (login required) and the agent
// can deep-link into a run with ?run=<run_id>&view=<view>.
const $ = selector => document.querySelector(selector);
const escape = value => String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
const levels = ['critical','high','medium','low','info'];
const root = document.getElementById('workspace');
const params = new URLSearchParams(location.search);
let data, view = ['overview','findings','evidence','trace','activity','report'].includes(params.get('view')) ? params.get('view') : 'overview', loadId = 0;
let wantedRun = params.get('run');
let lastTrigger = null;
let traceCursor = 0, traceTimer = null, traceSpeed = 1;
const sevLabel = level => ({critical:'kritis',high:'tinggi',medium:'sedang',low:'rendah',info:'info'})[level] ?? level;
const runStatus = status => ({completed:'Selesai',complete:'Selesai',succeeded:'Selesai',success:'Selesai',ok:'Selesai',failed:'Gagal',error:'Gagal',running:'Berjalan'})[String(status||'').toLowerCase()] ?? (status || 'Tidak diketahui');
const nice = value => String(value ?? '').replaceAll('_',' ').replaceAll('.', ' · ');
const date = value => value ? new Date(value).toLocaleString('id-ID', {dateStyle:'medium',timeStyle:'short'}) : 'Tidak tercatat';
const icon = name => `<svg class="ico" aria-hidden="true"><use href="#${name}"/></svg>`;
const empty = (text, title = '', action = '') => `<div class="empty">${title ? `<span class="empty-icon">${icon('i-shield')}</span><strong>${escape(title)}</strong>` : ''}<p>${escape(text)}</p>${action}</div>`;
const skeleton = () => `<div class="sk-stats" aria-hidden="true">${'<div><span class="skeleton" style="width:56px;height:34px"></span><span class="skeleton" style="width:96px;height:12px"></span></div>'.repeat(4)}</div><div class="sk-rows" aria-hidden="true">${'<span class="skeleton" style="height:56px"></span>'.repeat(4)}</div>`;
const setBusy = on => { $('#content').setAttribute('aria-busy', on ? 'true' : 'false'); };
function showError(text, retry) {
  const box = $('#message');
  box.className = 'flash is-error';
  box.innerHTML = `<span>${escape(text)}</span><button class="btn btn-sm" type="button" id="retry">Coba lagi</button>`;
  $('#retry').addEventListener('click', retry);
  window.aegis?.announce(text);
}
function clearMessage() { const box = $('#message'); box.className = ''; box.textContent = ''; }
const panel = (title, subtitle, body, action='') => `<section class="panel"><div class="panel-head"><div><h2>${escape(title)}</h2>${subtitle ? `<p class="panel-sub">${escape(subtitle)}</p>` : ''}</div>${action}</div>${body}</section>`;
// Render the report's Markdown vocabulary; raw HTML stays escaped.
function markdownInline(source) {
  const tokens = [];
  const token = html => { tokens.push(html); return `\u0000${tokens.length-1}\u0000`; };
  let text = String(source).replace(/\u0000/g, '').replace(/`([^`]+)`/g, (_, code) => token(`<code>${escape(code)}</code>`));
  text = text.replace(/\[([^\]\n]+)\]\(([^\s)]+)\)/g, (_, label, href) => {
    // Only explicit web links and in-document anchors are navigable.
    if (!/^(https?:\/\/|#[\w-])/i.test(href)) return label;
    return token(`<a href="${escape(href)}" rel="noreferrer noopener">${escape(label)}</a>`);
  });
  text = escape(text).replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/\*([^*\n]+)\*/g, '<em>$1</em>').replace(/\b_([^_\n]+)_\b/g, '<em>$1</em>');
  return text.replace(/\u0000(\d+)\u0000/g, (_, index) => tokens[Number(index)]);
}
function renderMarkdown(source) {
  const lines = String(source ?? '').replace(/\r\n?/g, '\n').split('\n');
  const output = [];
  const cells = line => line.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(cell=>cell.trim());
  const listMatch = line => /^(\s*)([-+*]|\d+[.)])\s+(.+)$/.exec(line);
  const isTable = index => index+1 < lines.length && lines[index].includes('|') && /^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?\s*$/.test(lines[index+1]);
  function list(index, indent) {
    const ordered = /^\d/.test(listMatch(lines[index])[2]);
    const tag = ordered ? 'ol' : 'ul';
    const start = ordered ? ` start="${parseInt(listMatch(lines[index])[2],10)}"` : '';
    let html = `<${tag}${start}>`;
    while (index < lines.length) {
      const match = listMatch(lines[index]);
      if (!match || match[1].length !== indent || /^\d/.test(match[2]) !== ordered) break;
      html += `<li>${markdownInline(match[3])}`;
      index++;
      while (index < lines.length) {
        const nested = listMatch(lines[index]);
        if (nested && nested[1].length > indent) {
          const result = list(index,nested[1].length); html += result.html; index = result.index;
        } else if (lines[index].trim() && !nested && /^\s+/.test(lines[index])) {
          html += ' ' + markdownInline(lines[index].trim()); index++;
        } else break;
      }
      html += '</li>';
    }
    return {html:html+`</${tag}>`, index};
  }
  for (let i=0;i<lines.length;) {
    const line = lines[i];
    if (!line.trim()) {i++;continue;}
    if (/^\s*```/.test(line)) {
      const block=[];i++;
      while(i<lines.length && !/^\s*```/.test(lines[i])) block.push(lines[i++]);
      if(i<lines.length)i++;
      output.push(`<pre><code>${escape(block.join('\n'))}</code></pre>`);continue;
    }
    const heading=/^(#{1,6})\s+(.+)$/.exec(line);
    if(heading){output.push(`<h${heading[1].length}>${markdownInline(heading[2])}</h${heading[1].length}>`);i++;continue;}
    if(/^\s*(---+|\*\*\*+)\s*$/.test(line)){output.push('<hr>');i++;continue;}
    if(isTable(i)) {
      const headers=cells(line);i+=2;const rows=[];
      while(i<lines.length && lines[i].includes('|') && lines[i].trim()) rows.push(cells(lines[i++]));
      output.push(`<div class="report-table"><table><thead><tr>${headers.map(c=>`<th scope="col">${markdownInline(c)}</th>`).join('')}</tr></thead><tbody>${rows.map(row=>`<tr>${headers.map((_,n)=>`<td>${markdownInline(row[n]||'')}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`);continue;
    }
    const match=listMatch(line);
    if(match){const result=list(i,match[1].length);output.push(result.html);i=result.index;continue;}
    if(/^>\s?/.test(line)) {
      const quote=[];while(i<lines.length && /^>\s?/.test(lines[i]))quote.push(lines[i++].replace(/^>\s?/,''));
      output.push(`<blockquote>${renderMarkdown(quote.join('\n'))}</blockquote>`);continue;
    }
    const paragraph=[line];i++;
    while(i<lines.length && lines[i].trim() && !/^(#{1,6}\s|\s*```|>|\s*---+\s*$)/.test(lines[i]) && !listMatch(lines[i]) && !isTable(i)) paragraph.push(lines[i++]);
    output.push(`<p>${markdownInline(paragraph.join(' '))}</p>`);
  }
  return output.join('\n');
}
async function request(url) {
  const response = await fetch(url, { headers: { Accept: 'application/json' } });
  // A run that is not yours, or no longer recorded, is a 404 (InvestigationRunPolicy).
  if (response.status === 404) throw new Error('Investigasi ini tidak ditemukan atau bukan milikmu. Pilih investigasi lain dari daftar.');
  if (response.status === 401 || response.status === 419) throw new Error('Sesi sudah habis. Muat ulang halaman ini, lalu masuk lagi.');
  if (!response.ok) throw new Error('Catatan investigasi tidak bisa dimuat. Pastikan server berjalan, lalu coba lagi.');
  return response.json();
}
async function loadRuns(event) {
  const manual = event instanceof Event;
  pauseTrace();
  $('#refresh').disabled = true;
  window.aegis?.pending($('#refresh'), true, 'Memuat ulang');
  clearMessage();
  if (!data) { $('#content').innerHTML = skeleton(); setBusy(true); }
  let ok = false;
  try {
    const previous = $('#run-select').value;
    const runs = await request(root.dataset.runsUrl);
    $('#run-select').innerHTML = runs.map(r => `<option value="${escape(r.directory)}">${escape(r.directory)} · ${escape(nice(r.skill))}</option>`).join('');
    if (wantedRun && runs.some(r => r.directory === wantedRun)) $('#run-select').value = wantedRun;
    else if (runs.some(r => r.directory === previous)) $('#run-select').value = previous;
    wantedRun = null;
    if (!runs.length) {
      data = null;
      $('#run-status').textContent = 'Belum ada';
      $('#content').innerHTML = panel('Siap dipakai', '', empty('Jalankan investigasi pertama, atau tanya Asisten AI. Temuannya muncul di sini.', 'Belum ada investigasi', '<a class="btn btn-primary" href="?new=1#new-run">Jalankan investigasi</a>'));
      setBusy(false);
      ok = true;
      return;
    }
    await loadRun();
    ok = true;
  } catch (error) { setBusy(false); $('#content').replaceChildren(); showError(error.message, loadRuns); }
  finally {
    window.aegis?.pending($('#refresh'), false);
    $('#refresh').disabled = false;
    if (ok && manual) window.aegis?.toast('Catatan diperbarui.');
  }
}
async function loadRun() {
  pauseTrace();
  traceCursor = 0;
  const current = ++loadId;
  clearMessage();
  data = null;
  $('#content').innerHTML = skeleton();
  setBusy(true);
  try {
    const result = await request(root.dataset.runUrl.replace('__RUN__', encodeURIComponent($('#run-select').value)));
    if (current !== loadId) return;
    data = result;
    traceCursor = view === 'trace' ? 0 : data.events.length;
    $('#run-status').textContent = runStatus(data.run.status);
    $('#run-status').className = 'badge ' + (/complet|ok|success/i.test(data.run.status || '') ? 'b-ok' : /fail|error/i.test(data.run.status || '') ? 'b-high' : 'b-low');
    setBusy(false);
    render();
  } catch (error) { if (current === loadId) { setBusy(false); $('#content').replaceChildren(); showError(error.message, loadRun); } }
}
function findingRows(findings) {
  if (!findings.length) return empty('Tidak ada yang cocok. Kosongkan pencarian atau pilih tingkat lain.', 'Tidak ada temuan');
  return `<div class="ws-rows">${findings.map(f => { const sev = levels.includes(f.severity)?f.severity:'info'; return `<button type="button" class="finding-row" data-finding="${escape(f.id)}"><span class="severity-dot ${sev}" aria-hidden="true"></span><span class="severity ${sev}">${escape(sevLabel(f.severity))}</span><span class="finding-info"><strong>${escape(f.title)}</strong><small>${escape(f.id)} · ${(f.claims||[]).length} klaim</small></span><span class="chip-status ${f.status==='confirmed'?'':'muted'}">${f.status==='confirmed'?'Terbukti':f.status==='possible'?'Dugaan · perlu dicek':escape(f.status)}</span><span class="arrow" aria-hidden="true">→</span></button>`; }).join('')}</div>`;
}
function sortedFindings() {
  return [...data.findings].sort((a,b) => (levels.indexOf(a.severity)+1||99)-(levels.indexOf(b.severity)+1||99));
}
function activities(events) {
  return events.map(e => `<div class="activity-row"><time>${escape(new Date(e.at).toLocaleTimeString('id-ID'))}</time><div><strong>${escape(nice(e.type).toLowerCase())}</strong><small>Event ${escape(e.seq)}${e.data?.provider ? ' · '+escape(e.data.provider) : ''}</small></div></div>`).join('') || empty('Belum ada aktivitas tercatat.');
}
function syncUrl() {
  const url = new URL(location.href);
  if ($('#run-select').value) url.searchParams.set('run', $('#run-select').value);
  url.searchParams.set('view', view);
  history.replaceState(null, '', url);
}
function render() {
  if (!data) return;
  syncUrl();
  const titles = {overview:'Ringkasan investigasi',findings:'Temuan investigasi',evidence:'Catatan bukti',trace:'Jejak investigasi',activity:'Log aktivitas',report:'Laporan investigasi'};
  $('#page-title').textContent = titles[view];
  document.querySelectorAll('.nav[data-view]').forEach(button => { const on = button.dataset.view===view; button.classList.toggle('active',on); if (on) button.setAttribute('aria-current','page'); else button.removeAttribute('aria-current'); });
  const content = $('#content'); content.classList.remove('swap'); void content.offsetWidth; content.classList.add('swap');
  const counts = Object.fromEntries(levels.map(level => [level,data.findings.filter(f=>f.severity===level).length]));
  if (view === 'overview') { renderOverview(counts); return; }
  if (view === 'trace') { renderTrace(); return; }
  if (view === 'findings') {
    $('#content').innerHTML = panel('Temuan investigasi',`${data.findings.length} temuan · saring supaya fokus.`,`<div class="filterbar"><input id="search" type="search" placeholder="Cari temuan…" aria-label="Cari temuan"><select id="severity" aria-label="Saring tingkat"><option value="">Semua tingkat</option>${levels.map(l=>`<option value="${l}">${sevLabel(l)}</option>`).join('')}</select></div><div id="finding-results"></div>`);
    const filter = () => {const query = $('#search').value.toLowerCase();$('#finding-results').innerHTML = findingRows(sortedFindings().filter(f=>(!$('#severity').value || f.severity===$('#severity').value) && JSON.stringify(f).toLowerCase().includes(query)));};
    $('#search').addEventListener('input',filter);$('#severity').addEventListener('change',filter);filter();
  } else if (view === 'evidence') {
    $('#content').innerHTML = panel('Catatan bukti',`${data.observations.length} observasi · buka untuk melihat nilai yang tercatat dan asal-usulnya.`,(data.observations.length ? `<div class="records">${data.observations.map(o=>`<details class="record"><summary>${escape(nice(o.kind))} · ${escape(o.provider)}<br><span class="small-label">${escape(o.id)}</span></summary><pre>${escape(JSON.stringify(o,null,2))}</pre></details>`).join('')}</div>` : empty('Investigasi ini tidak mencatat bukti.', 'Tidak ada bukti')));
  } else if (view === 'activity') {
    $('#content').innerHTML = panel('Log aktivitas',`${data.events.length} event tercatat · yang terbaru di atas.`,activities([...data.events].reverse()));
  } else {
    $('#content').innerHTML = panel('Laporan investigasi','Laporan dari investigasi ini, apa adanya dari harness.',`<article class="report rendered-report">${renderMarkdown(data.report)}</article>`,'<button class="btn" id="download" type="button">Unduh laporan</button>');
    $('#download').addEventListener('click',()=>{const url=URL.createObjectURL(new Blob([data.report],{type:'text/markdown'}));const a=document.createElement('a');a.href=url;a.download='investigation-report.md';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);window.aegis?.toast('Laporan diunduh sebagai investigation-report.md.');});
  }
}
function milestoneMarkup() {
  const stages = [['Investigasi dimulai','RUN_STARTED'],['Izin diverifikasi','AUTHORITY_VERIFIED'],['Pengumpulan bukti dimulai','PROVIDER_STARTED'],['Temuan dicatat','FINDING_ADDED'],['Investigasi selesai','RUN_ENDED']];
  const start = data.events.find(e => e.type === 'RUN_STARTED');
  return `<ol class="milestones">${stages.map(([label,type]) => {
    const event = data.events.find(e => e.type === type);
    const elapsed = event && start ? (new Date(event.at)-new Date(start.at))/1000 : null;
    return `<li class="milestone ${event?'':'missing'}"><div><strong>${label}</strong><time>${event ? `${escape(date(event.at))} · ${escape(new Date(event.at).toLocaleTimeString('id-ID', {hour12:false}))}${elapsed !== null ? ` · +${elapsed.toFixed(3)}s` : ''}` : 'Tidak tercatat'}</time></div></li>`;
  }).join('')}</ol>`;
}
function renderOverview(counts) {
  const confirmed = data.findings.filter(f => f.status === 'confirmed').length;
  const possible = data.findings.filter(f => f.status === 'possible').length;
  const other = data.findings.length-confirmed-possible;
  const stats = [['Total temuan',data.findings.length,`${counts.critical} kritis · ${counts.high} tinggi`],['Terbukti / dugaan',`${confirmed} / ${possible}`,other ? `${other} status lain` : 'Tingkat keyakinan temuan'],['Catatan bukti',data.observations.length,'Observasi yang tercatat'],['Panggilan alat',data.run.summary?.provider_calls ?? '—',`${data.gaps.length} celah bukti`]];
  const targets = [...new Set(data.events.flatMap(e => e.type === 'CONTEXT_RESOLVED' ? (e.data?.grants || []).map(g=>g.alias).filter(Boolean) : []))];
  const context = [['Target',targets.join(', ') || 'Tidak tercatat'],['Scope',data.run.scope_id || 'Tidak tercatat'],['Jenis pemeriksaan',nice(data.run.skill)],['Model',data.run.model?.model_id || 'Tidak diketahui'],['Otoritas',data.run.authority || 'Tidak diketahui'],['Mulai',date(data.run.summary?.started_at || data.run.created_at)],['Selesai',date(data.run.summary?.ended_at)],['Status',runStatus(data.run.status)]];
  const max = Math.max(1,...Object.values(counts));
  const chart = `<div class="distribution" role="img" aria-label="Temuan per tingkat: ${escape(levels.map(l=>`${sevLabel(l)} ${counts[l]}`).join(', '))}">${levels.map((l,i)=>`<div class="chart-row ${l}"><span>${sevLabel(l)}</span><span class="bar-track"><i class="bar-fill" style="width:${counts[l]/max*100}%;--i:${i}"></i></span><b>${counts[l]}</b></div>`).join('')}</div>`;
  $('#content').innerHTML = `<div class="stats">${stats.map(([label,value,foot],i)=>`<section class="stat"><div class="stat-number${i===0&&counts.critical>0?' critical-text':''}">${escape(value)}</div><div class="stat-label">${label}</div><div class="stat-foot">${escape(foot)}</div></section>`).join('')}</div><div class="grid"><div>${panel('Tujuan investigasi','',`<p class="objective">${escape(data.run.objective || 'Tidak tercatat')}</p>`, '<button type="button" class="text-button" data-go="report">Baca laporan</button>')}${panel('Temuan untuk ditinjau','Diurutkan dari yang paling parah. Temuan dugaan masih perlu dicek.',findingRows(sortedFindings()),'<button type="button" class="text-button" data-go="findings">Semua temuan</button>')}${panel('Tahapan investigasi','Kapan tiap tahap pertama kali tercatat, dan berapa lama sejak investigasi dimulai.',milestoneMarkup(),'<button type="button" class="text-button" data-go="trace">Lihat jejak</button>')}</div><div>${panel('Temuan per tingkat','Jumlah untuk investigasi ini.',chart)}${panel('Konteks investigasi','',`<div class="scope">${context.map(([label,value])=>`<div>${label}<b>${escape(value)}</b></div>`).join('')}</div>`)}</div></div>`;
}
function pauseTrace() {
  if (traceTimer !== null) clearTimeout(traceTimer);
  traceTimer = null;
}
function traceRows() {
  return data.events.slice(0,traceCursor).reverse().map(e => {
    const details = e.data || {};
    const explanation = details.reason ?? details.reasons ?? details.evidence_needed ?? details.stop_reason;
    return `<details class="record"><summary><span class="trace-type">${escape(nice(e.type))}</span> <span class="small-label">#${escape(e.seq)}</span><br><time>${escape(e.at)}</time>${details.provider ? `<span class="badge">${escape(details.provider)}</span>` : ''}</summary>${explanation ? `<p class="trace-reason">${escape(typeof explanation === 'string' ? explanation : JSON.stringify(explanation))}</p>` : ''}<pre>${escape(JSON.stringify(e,null,2))}</pre></details>`;
  }).join('') || empty('Pemutaran ada di awal. Tekan Putar atau Event berikutnya.');
}
function updateTrace() {
  $('#trace-events').innerHTML = traceRows();
  $('#trace-progress').value = traceCursor;
  $('#trace-count').textContent = `${traceCursor} / ${data.events.length} event · ${traceCursor === data.events.length ? 'Akhir rekaman' : 'Memutar rekaman'} · event terbaru di atas`;
  $('#trace-play').textContent = traceTimer !== null ? 'Jeda' : 'Putar';
  $('#trace-next').disabled = traceCursor >= data.events.length;
  $('#trace-play').disabled = !data.events.length;
}
function scheduleTrace() {
  if (traceCursor >= data.events.length) { pauseTrace(); updateTrace(); return; }
  const previous = data.events[traceCursor-1];
  const next = data.events[traceCursor];
  const recordedGap = previous ? new Date(next.at)-new Date(previous.at) : 0;
  const delay = Math.min(3000, Math.max(350, Number.isFinite(recordedGap) ? recordedGap : 350))/traceSpeed;
  traceTimer = setTimeout(() => { traceTimer = null; traceCursor++; scheduleTrace(); updateTrace(); },delay);
}
function renderTrace() {
  $('#content').innerHTML = panel('Putar ulang rekaman', 'Memutar ulang event yang tersimpan untuk ditinjau. Ini tidak menjalankan alat atau investigasi baru.',`<div class="playback-controls"><button type="button" class="btn" id="trace-play">Putar</button><button type="button" class="btn" id="trace-next">Event berikutnya</button><button type="button" class="btn" id="trace-reset">Ulang</button><label for="trace-speed">Kecepatan</label><select id="trace-speed"><option value="0.5">0.5×</option><option value="1">1×</option><option value="2">2×</option><option value="4">4×</option></select><input id="trace-progress" type="range" min="0" max="${data.events.length}" value="${traceCursor}" aria-label="Jumlah event yang tampil"></div><div id="trace-count" class="trace-state" role="status" aria-live="polite"></div><p class="trace-note">Waktu aslinya tetap tercatat. Jeda pemutaran diatur 0,35–3 detik per event pada 1× supaya mudah dibaca, jadi bukan waktu eksekusi sebenarnya. Buka satu event untuk melihat keputusan dan rujukan yang tercatat.</p><div id="trace-events" class="trace-list"></div>`);
  $('#trace-speed').value = String(traceSpeed);
  $('#trace-play').addEventListener('click', () => {
    if (traceTimer !== null) pauseTrace();
    else { if (traceCursor >= data.events.length) traceCursor=0; scheduleTrace(); }
    updateTrace();
  });
  $('#trace-next').addEventListener('click', () => {pauseTrace(); traceCursor=Math.min(data.events.length,traceCursor+1);updateTrace();});
  $('#trace-reset').addEventListener('click', () => {pauseTrace();traceCursor=0;updateTrace();});
  $('#trace-progress').addEventListener('input', () => {pauseTrace();traceCursor=Number($('#trace-progress').value);updateTrace();});
  $('#trace-speed').addEventListener('change', () => {const playing=traceTimer!==null;pauseTrace();traceSpeed=Number($('#trace-speed').value);if(playing)scheduleTrace();updateTrace();});
  updateTrace();
}
document.addEventListener('click', event => {
  const target=event.target.closest('[data-view],[data-go],[data-finding]');
  if (!target) return;
  if (target.dataset.view || target.dataset.go) { pauseTrace(); view=target.dataset.view || target.dataset.go;render();return; }
  const finding=data?.findings.find(f=>f.id===target.dataset.finding);
  if (!finding) return;
  const ids=new Set((finding.claims||[]).flatMap(c=>c.supports||[]));
  const evidence=data.observations.filter(o=>ids.has(o.id));
  $('#detail-content').innerHTML=`<h2 class="detail-title">${escape(finding.title)}</h2><p><span class="severity ${levels.includes(finding.severity)?finding.severity:'info'}">● ${escape(sevLabel(finding.severity))}</span> &nbsp; <span class="badge ${finding.status==='confirmed'?'b-ok':'b-low'}">${finding.status==='confirmed'?'Terbukti':finding.status==='possible'?'Dugaan':escape(finding.status)}</span></p>${(finding.claims||[]).map(c=>`<div class="claim">${escape(c.statement)}<small>Keyakinan: ${escape(c.confidence)} · ${escape(c.confidence_basis)}</small></div>`).join('')}<h3>Observasi pendukung</h3>${evidence.map(o=>`<details class="record"><summary>${escape(o.id)} · ${escape(nice(o.kind))}</summary><pre>${escape(JSON.stringify(o,null,2))}</pre></details>`).join('') || '<p>Tidak ada observasi yang terhubung.</p>'}`;
  lastTrigger = target;
  $('#detail').showModal();
});
$('#close-detail').addEventListener('click',()=>$('#detail').close());
$('#detail').addEventListener('click',e=>{ if (e.target === e.currentTarget) e.currentTarget.close(); });
$('#detail').addEventListener('close',()=>{ lastTrigger?.focus?.({preventScroll:true}); });
$('#refresh').addEventListener('click',loadRuns);
$('#run-select').addEventListener('change',loadRun);
loadRuns();
