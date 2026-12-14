@php
    $views = ['overview' => 'Ringkasan', 'findings' => 'Temuan', 'evidence' => 'Bukti', 'trace' => 'Jejak', 'activity' => 'Aktivitas', 'report' => 'Laporan'];
    $openNew = $errors->any() || session('error') || request()->boolean('new');
@endphp
<x-console-layout title="Investigasi">
    <div id="workspace" class="ws"
         data-runs-url="{{ route('investigations.runs') }}"
         data-run-url="{{ str_replace('run-PLACEHOLDER', '__RUN__', route('investigations.run', ['run' => 'run-PLACEHOLDER'])) }}">

        <header class="page-head">
            <div>
                <h1 id="page-title">Ringkasan investigasi</h1>
                <p class="sub">Temuan, bukti, dan jejak lengkap setiap investigasi yang tercatat.</p>
            </div>
            <div class="head-actions">
                <button class="btn" id="refresh" type="button">Muat ulang</button>
            </div>
        </header>

        {{-- workspace.js switches the view without reloading. --}}
        <nav class="seg ws-tabs" aria-label="Tampilan investigasi">
            @foreach ($views as $key => $label)
                <button type="button" class="nav {{ $key === 'overview' ? 'active' : '' }}" data-view="{{ $key }}">{{ $label }}</button>
            @endforeach
        </nav>

        {{-- The run is one blocking request with no progress events, so while it runs the page shows
             honest feedback: elapsed time and what usually happens at that point, never fake steps. --}}
        <section class="panel ws-new" id="new-run"
                 x-data="{
                     open: @js($openNew),
                     skill: @js(old('skill', in_array(request('skill'), ['port_scan','log_analysis','entry_point','version_check'], true) ? request('skill') : 'port_scan')),
                     running: false, secs: 0, timer: null, target: '',
                     start(form) {
                         this.target = this.skill === 'entry_point' ? 'lab' : (form.target?.value || 'target');
                         this.running = true; this.secs = 0;
                         this.timer = setInterval(() => this.secs++, 1000);
                         window.aegis?.announce('Investigasi dimulai. Halaman ini diperbarui setelah selesai.');
                     },
                     get clock() { return Math.floor(this.secs / 60) + ':' + String(this.secs % 60).padStart(2, '0') },
                     get phase() { return this.secs < 15 ? 0 : this.secs < 60 ? 1 : this.secs < 150 ? 2 : 3 },
                 }"
                 x-init="if (open && location.hash === '#new-run') $nextTick(() => $el.scrollIntoView({ block: 'start' }))"
                 @pageshow.window="if ($event.persisted) { running = false; clearInterval(timer) }">
            <button type="button" class="ws-accordion" @click="open = !open" :aria-expanded="open" aria-controls="new-run-panel">
                <span><strong>Investigasi baru</strong><small>Atau tanya Asisten AI, nanti dia yang memilih pemeriksaannya.</small></span>
                <svg class="ico" :class="{ 'is-open': open }" aria-hidden="true"><use href="#i-chevron"/></svg>
            </button>
            <div id="new-run-panel" class="ws-accordion-panel" :class="{ 'is-open': open }" :inert="!open">
              <div>
                <div class="ws-running" x-show="running" x-cloak role="status" aria-live="polite">
                    <div class="ws-running-head">
                        <span class="ws-spinner" aria-hidden="true"></span>
                        <strong>Investigasi berjalan di <span x-text="target"></span></strong>
                        <span class="ws-clock" x-text="clock" aria-label="Waktu berjalan"></span>
                    </div>
                    <div class="ws-progress" aria-hidden="true"><i></i></div>
                    <p x-show="phase === 0">Memeriksa scope yang ditandatangani dan menyalakan harness.</p>
                    <p x-show="phase === 1" x-cloak>Menjalankan pemeriksaan dan mencatat bukti. Biasanya selesai kurang dari semenit.</p>
                    <p x-show="phase === 2" x-cloak>Masih bekerja, tidak ada yang salah. Investigasi pertama setelah instalasi, atau target yang lambat, bisa makan beberapa menit.</p>
                    <p x-show="phase === 3" x-cloak>Lebih lama dari biasanya. Investigasi berhenti sendiri setelah sekitar {{ (int) ceil(config('agent.harness.timeout') / 60) }} menit per langkah, lalu memberi tahu apa yang terjadi.</p>
                    <p class="hint">Biarkan tab ini terbuka. Hasilnya langsung muncul di sini begitu selesai.</p>
                </div>
                <form method="POST" action="{{ route('investigations.store') }}" class="ws-form" x-show="!running" @submit="start($el)" data-pending="Investigasi berjalan. Biasanya kurang dari semenit.">
                    @csrf
                    @if ($scopeError)
                        <p class="flash is-error" role="alert">{{ $scopeError }}</p>
                    @endif
                    <div class="grid-fields">
                        <div class="field">
                            <label class="label" for="skill">Jenis pemeriksaan</label>
                            <select class="input" id="skill" name="skill" x-model="skill">
                                <option value="port_scan">Scan port: layanan, versi, CVE yang diketahui</option>
                                <option value="log_analysis">Analisis log: brute force, login mencurigakan, pengintaian</option>
                                <option value="entry_point">Titik masuk: cocokkan bukti scan dan log</option>
                                <option value="version_check">Cek versi: hasil scan dibanding inventaris aset (server MCP)</option>
                            </select>
                        </div>
                        <div class="field" x-show="skill !== 'entry_point'">
                            <label class="label" for="target">Target (dari scope yang ditandatangani)</label>
                            <select class="input" id="target" name="target" :disabled="skill === 'entry_point'">
                                <template x-if="skill === 'port_scan' || skill === 'version_check'">
                                    <optgroup label="Host jaringan">
                                        @foreach ($scope->networkTargets() as $alias)
                                            <option value="{{ $alias }}" @selected(old('target') === $alias)>{{ $alias }}</option>
                                        @endforeach
                                    </optgroup>
                                </template>
                                <template x-if="skill === 'log_analysis'">
                                    <optgroup label="Sumber log">
                                        @foreach ($scope->logTargets() as $alias)
                                            <option value="{{ $alias }}" @selected(old('target') === $alias)>{{ $alias }}</option>
                                        @endforeach
                                    </optgroup>
                                </template>
                            </select>
                        </div>
                    </div>
                    <div class="field">
                        <label class="label" for="objective">Tujuan (opsional)</label>
                        <input class="input" id="objective" name="objective" value="{{ old('objective') }}" placeholder="misalnya: cari celah dari versi software di web server" maxlength="500" autocomplete="off">
                        <x-field-error name="objective" />
                    </div>
                    <label class="check"><input type="checkbox" name="approve" value="1"> <span>Izinkan langkah yang butuh persetujuan manusia, misalnya memanggil server MCP inventaris aset. Kalau tidak dicentang, langkah itu dilewati dan dicatat sebagai celah bukti.</span></label>
                    <div class="form-foot">
                        <button class="btn btn-primary" type="submit">Jalankan investigasi</button>
                        <p class="muted">Hanya berjalan di target terpilih dalam scope lab yang ditandatangani.</p>
                    </div>
                </form>
              </div>
            </div>
        </section>

        <div class="ws-toolbar">
            <label class="label" for="run-select">Investigasi</label>
            <select id="run-select" class="input" aria-describedby="message"></select>
            <span class="badge" id="run-status">Memuat</span>
        </div>
        <div id="message" role="status" aria-live="polite"></div>
        <div id="content" aria-busy="true">
            <div class="sk-stats" aria-hidden="true">@for ($i = 0; $i < 4; $i++)<div><span class="skeleton" style="width:56px;height:30px"></span><span class="skeleton" style="width:96px;height:12px"></span></div>@endfor</div>
            <div class="sk-rows" aria-hidden="true">@for ($i = 0; $i < 4; $i++)<span class="skeleton" style="height:52px"></span>@endfor</div>
        </div>

        <dialog id="detail" class="drawer" aria-labelledby="detail-eyebrow">
            <div class="drawer-inner">
                <div class="drawer-head"><span class="ws-eyebrow" id="detail-eyebrow">Detail temuan</span><button id="close-detail" class="round-btn" type="button" aria-label="Tutup detail"><svg class="ico" aria-hidden="true"><use href="#i-close"/></svg></button></div>
                <div id="detail-content"></div>
            </div>
        </dialog>
    </div>

    <x-slot name="scripts">
        @vite('resources/js/workspace.js')
    </x-slot>
</x-console-layout>
