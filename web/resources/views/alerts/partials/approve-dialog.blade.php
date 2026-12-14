{{-- Izinkan / Tolak dialog, driven by resources/js/approve-action.js (x-data="approveAction").
     Every decision asks for the password again (AUTHN-07, APR-01) and sends the SHA-256 the card
     showed, so the approval is bound to exactly those parameters (APR-02). --}}
<dialog class="modal" x-ref="dialog" aria-labelledby="approve-title" @close="done && location.reload()">
    <template x-if="action">
        <form @submit.prevent="submit()">
            <h2 id="approve-title" x-text="done ? 'Tersimpan' : (action.decision === 'approve' ? 'Izinkan tindakan ini?' : 'Tolak tindakan ini?')"></h2>

            <template x-if="done">
                <p x-text="action.decision === 'approve' ? 'AEGIS akan menjalankan tindakan ini sekarang. Hasilnya muncul di halaman ini.' : 'Tindakan ini tidak akan dijalankan.'"></p>
            </template>

            <template x-if="!done">
                <div>
                    <p><strong x-text="action.title"></strong></p>
                    <p class="faint" style="font-size:13px">Sidik SHA-256: <span class="mono" x-text="action.hash.slice(0, 16) + '…'"></span></p>
                    <input type="text" class="sr-only" value="{{ auth()->user()->email }}" autocomplete="username" tabindex="-1" aria-hidden="true" readonly>
                    <div class="field">
                        <label class="label" for="approve-password">Password akunmu</label>
                        <input class="input" id="approve-password" type="password" x-ref="password" x-model="password" autocomplete="current-password"
                               :aria-invalid="error ? 'true' : null" aria-describedby="approve-error">
                    </div>
                </div>
            </template>

            <p class="error" id="approve-error" x-show="error" x-text="error" role="alert"></p>
            <div class="form-foot" style="justify-content:flex-end">
                <button type="button" class="btn btn-ghost" @click="close()" x-text="done ? 'Tutup' : 'Batal'">Batal</button>
                <button type="submit" class="btn btn-primary" x-show="!done" :disabled="busy" :aria-busy="busy"
                        x-text="busy ? 'Sebentar…' : (action.decision === 'approve' ? 'Izinkan' : 'Tolak')">Izinkan</button>
            </div>
        </form>
    </template>
</dialog>
