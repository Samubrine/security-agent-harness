// Izinkan / Tolak on Detail kejadian (alerts/show.blade.php, #46), through the team's
// POST /api/v1/alerts/{alert_id}/actions/{action_id}/resolve. The owner's password is asked on
// every decision (AUTHN-07) and the card's SHA-256 is sent as args_hash (APR-02), so the server
// refuses the approval if the action's parameters changed after the page was rendered.
export default () => ({
    action: null,
    password: '',
    error: '',
    busy: false,
    done: false,

    open(action) {
        Object.assign(this, { action, password: '', error: '', busy: false, done: false });
        this.$refs.dialog.showModal();
        this.$nextTick(() => this.$refs.password?.focus());
    },
    // The dialog's @close reloads after a decision, so the card shows its new state.
    close() { this.$refs.dialog.close(); },

    async submit() {
        if (this.busy || this.done) return;
        if (!this.password) { this.error = 'Tulis passwordmu.'; return; }
        this.busy = true;
        this.error = '';
        const root = this.$root.dataset;
        const url = root.resolveUrl
            .replace('__ALERT__', encodeURIComponent(root.alertId))
            .replace('__ACTION__', encodeURIComponent(this.action.actionId));
        const body = { decision: this.action.decision, current_password: this.password };
        if (this.action.decision === 'approve') body.args_hash = this.action.hash;
        if (root.serverId) body.server_id = Number(root.serverId);
        const r = await this.api(url, body);
        this.busy = false;
        this.password = '';
        if (r.ok) {
            this.done = true;
            window.aegis?.announce(this.action.decision === 'approve' ? 'Tindakan diizinkan' : 'Tindakan ditolak');
            return;
        }
        this.error = this.problem(r);
    },
    problem(r) {
        const code = r.data?.error ?? '';
        if (code === 'password_confirmation_required') return 'Password salah.';
        if (code === 'password_attempts_exceeded' || r.status === 429) return 'Terlalu sering mencoba. Tunggu sebentar, lalu coba lagi.';
        if (code === 'approval_expired') return 'Permintaan izin ini sudah lewat 15 menit. Minta AI memeriksa ulang kejadian ini.';
        if (code === 'args_hash_mismatch') return 'Isi tindakan ini berubah setelah halaman dibuka. Muat ulang halaman, lalu periksa lagi sebelum memberi izin.';
        if (code === 'action_not_pending' || r.status === 409) return 'Tindakan ini sudah diputuskan. Muat ulang halaman untuk melihat statusnya.';
        if (code === 'run_stopped_max_rejections') return 'Tindakan jenis ini sudah ditolak 3 kali, jadi pemeriksaan ini dihentikan.';
        if (code === 'protected_allowlist_target') return 'Alamat ini ada di daftar yang dilindungi dan tidak bisa diblokir.';
        if (code === 'tier3_no_execution_path') return 'Ini saran yang harus kamu kerjakan sendiri; AEGIS tidak bisa menjalankannya.';
        if (code === 'invalid_ttl' || code === 'invalid_action_parameters') return 'Isi tindakan ini tidak valid, jadi AEGIS menolak menjalankannya.';
        if (r.status === 419) return 'Sesi sudah habis. Muat ulang halaman ini.';
        if (r.status === 404) return 'Tindakan ini tidak ditemukan. Muat ulang halaman ini.';
        if (r.status === 422) {
            const firstFieldError = r.data?.errors && typeof r.data.errors === 'object'
                ? Object.values(r.data.errors).flat().find((msg) => typeof msg === 'string' && msg.trim() !== '')
                : null;
            if (firstFieldError) return firstFieldError;
            if (typeof r.data?.message === 'string' && r.data.message.trim() !== '') return r.data.message.trim();
            return 'Permintaan ditolak oleh server AEGIS karena data tidak valid.';
        }
        if (r.status >= 500) return 'Terjadi kesalahan di server AEGIS. Coba lagi sebentar lagi; kalau tetap gagal, minta pengelola AEGIS memeriksa log-nya.';
        return 'Gagal tersambung ke AEGIS. Periksa koneksimu, lalu coba lagi.';
    },
    async api(url, body) {
        try {
            const r = await fetch(url, {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    Accept: 'application/json',
                    'Content-Type': 'application/json',
                    'X-Requested-With': 'XMLHttpRequest',
                    'X-CSRF-TOKEN': document.querySelector('meta[name=csrf-token]')?.content ?? '',
                },
                body: JSON.stringify(body),
            });
            let data = {};
            try { data = await r.json(); } catch {}
            return { ok: r.ok, status: r.status, data };
        } catch {
            return { ok: false, status: 0, data: {} };
        }
    },
});
