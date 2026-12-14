{{-- Verifikasi dialog, driven by resources/js/verify-server.js (x-data="verifyServer" on the panel).
     Local/Docker: password consent. External: token file over HTTPS. --}}
<dialog class="modal verify-modal" x-ref="verify" aria-labelledby="verify-title" @close="done && location.reload()">
    <template x-if="server">
        <form @submit.prevent="check()">
            <h2 id="verify-title" x-text="done ? 'Terverifikasi' : 'Verifikasi ' + server.alias"></h2>

            <template x-if="done">
                <p>AEGIS sekarang boleh memeriksa <strong x-text="server.alias"></strong> secara aktif. Investigasi dan Asisten AI bisa memakai server ini.</p>
            </template>

            <template x-if="!done && server.kind !== 'external'">
                <div>
                    <p>Ini server lokal atau container Docker (<span class="mono" x-text="server.address"></span>). Dengan menulis password, kamu menyatakan server ini milikmu dan mengizinkan AEGIS memeriksanya.</p>
                    <input type="text" class="sr-only" value="{{ auth()->user()->email }}" autocomplete="username" tabindex="-1" aria-hidden="true" readonly>
                    <div class="field">
                        <label class="label" for="verify-password">Password akunmu</label>
                        <input class="input" id="verify-password" type="password" x-ref="verifyPassword" x-model="password" autocomplete="current-password"
                               :aria-invalid="error ? 'true' : null" aria-describedby="verify-error">
                    </div>
                </div>
            </template>

            <template x-if="!done && server.kind === 'external'">
                <div>
                    <p>Buktikan kamu pengelola <span class="mono" x-text="server.address"></span>: taruh file berisi token ini di servermu, lalu klik Cek sekarang.</p>
                    <p class="muted" x-show="busy && !challenge">Menyiapkan token…</p>
                    <template x-if="challenge">
                        <ol class="how-steps">
                            <li>Buat file yang bisa dibuka di <span class="mono verify-url" x-text="challenge.url"></span></li>
                            <li>Isi file itu hanya dengan token ini:
                                <div class="cmd"><code x-text="challenge.token"></code>
                                    <button type="button" class="btn btn-sm" @click="copyToken()" x-text="copied ? 'Tersalin' : 'Salin'"></button></div>
                            </li>
                            <li>Token berlaku sampai <span x-text="new Date(challenge.expires_at).toLocaleString('id-ID', { dateStyle: 'medium', timeStyle: 'short' })"></span>.</li>
                        </ol>
                    </template>
                </div>
            </template>

            <p class="error" id="verify-error" x-show="error" x-text="error" role="alert"></p>
            <div class="form-foot" style="justify-content:flex-end">
                <button type="button" class="btn btn-ghost" @click="close()" x-text="done ? 'Tutup' : 'Batal'">Batal</button>
                <button type="submit" class="btn btn-primary" x-show="!done" :disabled="busy || (server.kind === 'external' && !challenge)" :aria-busy="busy"
                        x-text="busy ? 'Sebentar…' : (server.kind === 'external' ? 'Cek sekarang' : 'Verifikasi')">Verifikasi</button>
            </div>
        </form>
    </template>
</dialog>
