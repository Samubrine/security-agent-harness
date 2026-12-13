// Verifikasi (servers/index.blade.php): prove a server is the owner's, through the team's
// POST /api/v1/servers/{id}/verify. Local/Docker servers: the owner's password is the consent
// (OWN-06). External servers: a token file at https://{address}/.well-known/aegis-verify.txt
// (OWN-02), fetched from servers.challenge. Verifying mints the owner's signed scope, which is
// what lets Investigasi and the assistant check that server.
export default () => ({
    server: null,
    password: '',
    challenge: null,
    error: '',
    busy: false,
    done: false,
    copied: false,

    // /servers?verifikasi=dvwa (from a refused scan) opens that server's dialog straight away.
    init() {
        const alias = new URLSearchParams(location.search).get('verifikasi');
        if (!alias) return;
        history.replaceState(null, '', location.pathname);
        this.$nextTick(() => this.$root.querySelector(`[data-verify="${CSS.escape(alias)}"]`)?.click());
    },

    async open(server) {
        Object.assign(this, { server, password: '', challenge: null, error: '', busy: false, done: false, copied: false });
        this.$refs.verify.showModal();
        if (server.kind === 'external') {
            this.busy = true;
            const r = await this.api('POST', server.challengeUrl);
            this.busy = false;
            if (r.ok) this.challenge = r.data;
            else this.error = 'Gagal menyiapkan token verifikasi. Tutup lalu coba lagi.';
        } else {
            this.$nextTick(() => this.$refs.verifyPassword?.focus());
        }
    },
    // The dialog's @close reloads after a success, so the badge and Investigasi pick it up.
    close() { this.$refs.verify.close(); },

    async check() {
        if (this.busy || this.done) return;
        const local = this.server.kind !== 'external';
        if (local && !this.password) { this.error = 'Tulis passwordmu.'; return; }
        this.busy = true;
        this.error = '';
        const r = await this.api('POST', this.server.verifyUrl, local ? { current_password: this.password } : {});
        this.busy = false;
        this.password = '';
        if (r.ok && r.data.verification_status === 'verified') {
            this.done = true;
            window.aegis?.announce(`${this.server.alias} terverifikasi`);
            return;
        }
        this.error = this.problem(r, local);
    },
    problem(r, local) {
        if (r.status === 429) return 'Terlalu sering mencoba. Tunggu sebentar, lalu coba lagi.';
        if (r.status === 419) return 'Sesi sudah habis. Muat ulang halaman ini.';
        if (r.status === 422 && local) {
            return /password/i.test(r.data.message ?? '')
                ? 'Password salah.'
                : 'Alamat server ini tidak bisa diverifikasi sebagai server lokal. Pastikan alamatnya IP jaringan lokal atau nama container.';
        }
        if (r.status === 422) {
            return `AEGIS belum bisa membaca token di ${this.challenge?.url ?? 'servermu'}. Pastikan file itu bisa dibuka lewat HTTPS dan isinya persis token di atas.`;
        }
        if (r.status >= 500) return 'Terjadi kesalahan di server AEGIS. Coba lagi sebentar lagi; kalau tetap gagal, minta pengelola AEGIS memeriksa log-nya.';
        return 'Gagal tersambung ke AEGIS. Periksa koneksimu, lalu coba lagi.';
    },
    copyToken() {
        navigator.clipboard?.writeText(this.challenge.token);
        this.copied = true;
        setTimeout(() => { this.copied = false; }, 1600);
    },
    async api(method, url, body) {
        try {
            const r = await fetch(url, {
                method,
                credentials: 'same-origin',
                headers: {
                    Accept: 'application/json',
                    'Content-Type': 'application/json',
                    'X-Requested-With': 'XMLHttpRequest',
                    'X-CSRF-TOKEN': document.querySelector('meta[name=csrf-token]')?.content ?? '',
                },
                body: body ? JSON.stringify(body) : undefined,
            });
            let data = {};
            try { data = await r.json(); } catch {}
            return { ok: r.ok, status: r.status, data };
        } catch {
            return { ok: false, status: 0, data: {} };
        }
    },
});
