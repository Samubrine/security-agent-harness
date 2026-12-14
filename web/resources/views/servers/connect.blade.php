{{-- Hubungkan log (design.md §5): one page from "which log" to "first alert arrived".
     The snippets are built in the browser (resources/js/log-connect.js) from $setup; tokens are
     issued and revoked through the team's /api/v1/servers/{id}/tokens, password confirmed there. --}}
@php
    $host = parse_url($setup['ingestUrl'], PHP_URL_HOST);
    $needsHttps = str_starts_with($setup['ingestUrl'], 'http://') && ! in_array($host, ['127.0.0.1', 'localhost', '::1'], true);
    $types = [
        'auth' => ['Login SSH', 'auth.log: percobaan login dan brute force.'],
        'access' => ['Web server', 'Access log nginx atau Apache: probe dan injeksi.'],
        'docker' => ['Container Docker', 'Log container yang ditulis ke stdout.'],
    ];
@endphp
<x-console-layout :title="'Hubungkan log · '.$server->alias">
    <div class="page-head">
        <div>
            <a class="back" href="{{ route('servers.index') }}"><svg class="ico" aria-hidden="true"><use href="#i-back"/></svg>Server dan log</a>
            <h1>Hubungkan log</h1>
            <p class="sub"><span class="mono">{{ $server->alias }}</span> · {{ $server->address }}</p>
        </div>
    </div>

    <noscript><p class="notice">Halaman ini butuh JavaScript untuk membuat token dan config. Kamu tetap bisa membuat token lewat <code>php artisan aegis:ingest-token</code>.</p></noscript>

    <div class="connect" x-data="logConnect(@js($setup))">
        <section class="panel connect-status" :class="'is-' + state" aria-live="polite" aria-labelledby="connect-state">
            <span class="connect-dot" aria-hidden="true"></span>
            <div>
                <strong id="connect-state" x-text="stateTitle">Belum terhubung</strong>
                <p x-text="stateText">Buat token di langkah 2, lalu jalankan collector di servermu.</p>
            </div>
        </section>

        <ol class="connect-steps">
            <li class="panel" aria-labelledby="step-1">
                <span class="welcome-mark" aria-hidden="true">1</span>
                <div>
                    <h2 id="step-1">Log apa yang mau dibaca?</h2>
                    <div class="log-types" role="radiogroup" aria-labelledby="step-1">
                        @foreach ($types as $value => [$label, $text])
                            <label class="log-type">
                                <input type="radio" name="log-type" value="{{ $value }}" x-model="source">
                                <strong>{{ $label }}</strong>
                                <small>{{ $text }}</small>
                            </label>
                        @endforeach
                    </div>
                    <div class="field" x-show="source !== 'docker'">
                        <label class="label" for="log-path">Lokasi file log di server</label>
                        <input class="input mono" id="log-path" x-model="paths[source]" autocomplete="off" spellcheck="false">
                        <p class="hint">Isian awal adalah lokasi yang umum. Ubah kalau servermu menyimpannya di tempat lain.</p>
                    </div>
                    <div class="field" x-show="source === 'docker'" x-cloak>
                        <label class="label" for="log-container">Nama container</label>
                        <input class="input mono" id="log-container" x-model="container" placeholder="contoh: web-app" autocomplete="off" spellcheck="false">
                        <p class="hint">Lihat namanya dengan <code>docker ps</code>.</p>
                    </div>
                </div>
            </li>

            <li class="panel" aria-labelledby="step-2">
                <span class="welcome-mark" aria-hidden="true">2</span>
                <div>
                    <h2 id="step-2">Buat token</h2>
                    <p class="step-text">Token membuktikan log datang dari servermu. Satu token untuk satu server.</p>

                    <div class="fresh" x-show="fresh" x-cloak role="status">
                        <svg class="ico" aria-hidden="true"><use href="#i-warn"/></svg>
                        <p><strong>Token baru sudah terisi di langkah 3.</strong> Token dan secret hanya tampil sekali, jadi salin atau download sekarang. Kalau halaman ini ditutup, buat token baru.</p>
                    </div>

                    <ul class="token-list" x-show="tokens.length" x-cloak>
                        <template x-for="t in tokens" :key="t.id">
                            <li :class="{ 'is-revoked': !t.active }">
                                <div>
                                    <span class="mono" x-text="t.token_prefix + '…'"></span>
                                    <small x-text="(t.active ? 'Dibuat ' + when(t.created_at) : 'Dicabut') + ' · ' + (t.last_used_at ? 'terakhir mengirim ' + when(t.last_used_at) : 'belum pernah mengirim')"></small>
                                </div>
                                <button type="button" class="btn btn-ghost btn-sm" x-show="t.active" @click="ask('revoke', t.id)" :aria-label="'Cabut token ' + t.token_prefix">Cabut</button>
                            </li>
                        </template>
                    </ul>

                    <button type="button" class="btn needs-js" :class="active.length ? 'btn-ghost' : 'btn-primary'" @click="ask('create')"
                            x-text="active.length ? 'Buat token baru' : 'Buat token'">Buat token</button>
                </div>
            </li>

            <li class="panel" aria-labelledby="step-3">
                <span class="welcome-mark" aria-hidden="true">3</span>
                <div>
                    <div class="step-head">
                        <h2 id="step-3">Pasang di server</h2>
                        <div class="seg os-toggle" role="group" aria-label="Sistem operasi server">
                            <button type="button" :class="{ 'is-active': os === 'linux' }" :aria-pressed="os === 'linux'" @click="os = 'linux'">Linux / macOS</button>
                            <button type="button" :class="{ 'is-active': os === 'windows' }" :aria-pressed="os === 'windows'" @click="os = 'windows'">Windows</button>
                        </div>
                    </div>
                    <p class="step-text">Jalankan dari folder <code>harness</code> AEGIS di server yang log-nya mau dibaca.</p>

                    <h3 class="snip-title">a. Simpan token sebagai environment variable</h3>
                    <div class="cmd cmd-block">
                        <pre><code x-text="env"></code></pre>
                        <button type="button" class="btn btn-sm needs-js" @click="copy(env, 'env')" x-text="copied === 'env' ? 'Tersalin' : 'Salin'">Salin</button>
                    </div>

                    <h3 class="snip-title">b. Simpan config ini sebagai <code x-text="fileName"></code></h3>
                    <div class="cmd cmd-block">
                        <pre><code x-text="yaml"></code></pre>
                        <div class="cmd-actions">
                            <button type="button" class="btn btn-sm needs-js" @click="copy(yaml, 'yaml')" x-text="copied === 'yaml' ? 'Tersalin' : 'Salin'">Salin</button>
                            <button type="button" class="btn btn-sm btn-ghost needs-js" @click="download()">Download</button>
                        </div>
                    </div>
                    <p class="hint" x-show="!sourceReady" x-cloak>Isi nama container di langkah 1 dulu.</p>
                    @if ($needsHttps)
                        <p class="hint hint-warn">AEGIS dibuka lewat http://. Collector di komputer lain hanya mau mengirim ke alamat https://, jadi pasang HTTPS dulu atau jalankan collector di komputer ini.</p>
                    @endif

                    <h3 class="snip-title">c. Jalankan collector</h3>
                    <div class="cmd">
                        <code x-text="runCommand"></code>
                        <button type="button" class="btn btn-sm needs-js" @click="copy(runCommand, 'run')" x-text="copied === 'run' ? 'Tersalin' : 'Salin'">Salin</button>
                    </div>
                </div>
            </li>

            <li class="panel" aria-labelledby="step-4">
                <span class="welcome-mark" aria-hidden="true">4</span>
                <div>
                    <h2 id="step-4">Kirim alert uji</h2>
                    <p class="step-text">Collector hanya mengirim saat ada yang mencurigakan. Untuk mengecek sambungannya sekarang, putar ulang contoh log serangan SSH. Status di atas berubah jadi <strong>Aktif</strong> begitu alert-nya diterima.</p>
                    <div class="cmd">
                        <code x-text="testCommand"></code>
                        <button type="button" class="btn btn-sm needs-js" @click="copy(testCommand, 'test')" x-text="copied === 'test' ? 'Tersalin' : 'Salin'">Salin</button>
                    </div>
                    <p class="hint">Alert uji muncul di daftar alert seperti alert biasa. Tandai selesai setelah kamu lihat.</p>
                </div>
            </li>
        </ol>

        <dialog class="modal" x-ref="dialog" aria-labelledby="token-dialog-title" data-backdrop-close>
            <form @submit.prevent="confirm()">
                <input type="text" class="sr-only" :value="email" autocomplete="username" tabindex="-1" aria-hidden="true" readonly>
                <h2 id="token-dialog-title" x-text="dialog.mode === 'create' ? 'Buat token untuk {{ $server->alias }}' : 'Cabut token ini?'"></h2>
                <p x-text="dialog.mode === 'create'
                    ? 'Tulis passwordmu untuk memastikan ini kamu. Token dan secret hanya tampil sekali.'
                    : 'Collector yang memakai token ini langsung tidak bisa mengirim alert lagi.'"></p>
                <div class="field">
                    <label class="label" for="token-password">Password</label>
                    <input class="input" id="token-password" type="password" x-ref="password" x-model="dialog.password" autocomplete="current-password"
                           :aria-invalid="dialog.error ? 'true' : null" aria-describedby="token-password-error">
                    <p class="error" id="token-password-error" x-show="dialog.error" x-text="dialog.error" role="alert"></p>
                </div>
                <div class="form-foot" style="justify-content:flex-end">
                    <button type="button" class="btn btn-ghost" data-dialog-close>Batal</button>
                    <button type="submit" class="btn" :class="dialog.mode === 'create' ? 'btn-primary' : 'btn-danger'" :disabled="dialog.busy" :aria-busy="dialog.busy"
                            x-text="dialog.busy ? 'Sebentar…' : (dialog.mode === 'create' ? 'Buat token' : 'Cabut token')">Buat token</button>
                </div>
            </form>
        </dialog>
    </div>
</x-console-layout>
