// Hubungkan log (servers/connect.blade.php): pick a log, issue a token, copy the collector config,
// and watch the first alert arrive. Tokens are issued and revoked through the team's
// /api/v1/servers/{id}/tokens (password confirmed there); the plaintext token and secret live only
// in this page's memory and are never sent back to the server or stored.
const SOURCES = {
    auth: { type: 'file', format: 'auth', path: '/var/log/auth.log', file: 'auth.log' },
    access: { type: 'file', format: 'access', path: '/var/log/nginx/access.log', file: 'access.log' },
    docker: { type: 'docker_logs', format: 'auto' },
};

const rtf = new Intl.RelativeTimeFormat('id', { numeric: 'auto' });
function ago(iso, now) {
    if (!iso) return null;
    const s = Math.round((new Date(iso).getTime() - now) / 1000);
    const abs = Math.abs(s);
    if (abs < 45) return 'baru saja';
    if (abs < 3600) return rtf.format(Math.round(s / 60), 'minute');
    if (abs < 86400) return rtf.format(Math.round(s / 3600), 'hour');
    return rtf.format(Math.round(s / 86400), 'day');
}

export default (setup) => ({
    ...setup,
    source: 'auth',
    paths: { auth: SOURCES.auth.path, access: SOURCES.access.path },
    container: '',
    // The server's OS, not this browser's: most servers are Linux.
    os: 'linux',
    fresh: null,
    copied: null,
    now: Date.now(),
    dialog: { mode: 'create', tokenId: null, password: '', error: '', busy: false },

    init() {
        const poll = async () => {
            if (document.visibilityState !== 'visible') return;
            const r = await this.api('GET', this.tokensUrl);
            if (r.ok && Array.isArray(r.data.data)) this.tokens = r.data.data;
            this.now = Date.now();
        };
        this.timer = setInterval(poll, 5000);
        this.clock = setInterval(() => { this.now = Date.now(); }, 15000);
        document.addEventListener('visibilitychange', poll);
    },
    destroy() { clearInterval(this.timer); clearInterval(this.clock); },

    get active() { return this.tokens.filter((t) => t.active); },
    get lastUsed() {
        return this.active.map((t) => t.last_used_at).filter(Boolean).sort().at(-1) ?? null;
    },
    get state() {
        if (this.active.length === 0) return 'none';
        return this.lastUsed ? 'live' : 'waiting';
    },
    get stateTitle() {
        return { none: 'Belum terhubung', waiting: 'Menunggu alert pertama…', live: 'Aktif' }[this.state];
    },
    get stateText() {
        if (this.state === 'none') return 'Buat token di langkah 2, lalu jalankan collector di servermu.';
        if (this.state === 'waiting') return 'Collector baru mengirim saat ada kejadian mencurigakan. Kirim alert uji di langkah 4 untuk mengecek sambungannya.';
        return `Alert terakhir diterima ${ago(this.lastUsed, this.now)}.`;
    },
    when(iso) { return ago(iso, this.now); },

    get fileName() { return `aegis-${this.alias}.yaml`; },
    get tokenVar() { return `AEGIS_INGEST_TOKEN_${this.envSuffix}`; },
    get secretVar() { return `AEGIS_INGEST_SECRET_${this.envSuffix}`; },
    get sourceReady() { return this.source !== 'docker' || this.container.trim() !== ''; },

    get yaml() {
        const s = SOURCES[this.source];
        const lines = [
            `# Collector AEGIS untuk ${this.alias}.`,
            `# Token dan secret dibaca dari ${this.tokenVar} / ${this.secretVar}, bukan dari file ini.`,
            'siem_source: aegis-siem',
            `sensor: ${this.alias}-collector`,
            `db_path: siem-${this.alias}.sqlite`,
            'ingest:',
            `  url: ${this.ingestUrl}`,
            '  servers:',
            `    ${this.alias}: {}`,
            'sources:',
            `  - id: ${this.alias}-${this.source}`,
            `    type: ${s.type}`,
        ];
        if (s.type === 'file') lines.push(`    path: ${(this.paths[this.source] || s.path).trim()}`);
        else lines.push(`    container: ${this.container.trim() || 'nama-container'}`);
        lines.push(`    format: ${s.format}`, `    host_alias: ${this.alias}`);
        if (s.file) lines.push(`    log_file: ${s.file}`);
        return lines.join('\n') + '\n';
    },
    get env() {
        const token = this.fresh?.token ?? '<token dari langkah 2>';
        const secret = this.fresh?.secret ?? '<secret dari langkah 2>';
        return this.os === 'windows'
            ? `$env:${this.tokenVar} = "${token}"\n$env:${this.secretVar} = "${secret}"`
            : `export ${this.tokenVar}="${token}"\nexport ${this.secretVar}="${secret}"`;
    },
    get runCommand() { return `harness siem run -c ${this.fileName}`; },
    get testCommand() {
        return `harness siem replay tests/fixtures/logs/auth.log --host ${this.alias} --format auth -c ${this.fileName} --send`;
    },

    copy(text, key) {
        navigator.clipboard?.writeText(text);
        this.copied = key;
        window.aegis?.announce('Tersalin');
        setTimeout(() => { if (this.copied === key) this.copied = null; }, 1600);
    },
    download() {
        const url = URL.createObjectURL(new Blob([this.yaml], { type: 'text/yaml' }));
        const a = Object.assign(document.createElement('a'), { href: url, download: this.fileName });
        document.body.append(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    },

    ask(mode, tokenId = null) {
        this.dialog = { mode, tokenId, password: '', error: '', busy: false };
        this.$refs.dialog.showModal();
        this.$nextTick(() => this.$refs.password.focus());
    },
    async confirm() {
        const d = this.dialog;
        if (d.busy) return;
        if (!d.password) { d.error = 'Tulis passwordmu.'; return; }
        d.busy = true;
        d.error = '';
        const r = d.mode === 'create'
            ? await this.api('POST', this.tokensUrl, { name: `${this.alias}-collector`, current_password: d.password })
            : await this.api('DELETE', `${this.tokensUrl}/${d.tokenId}`, { current_password: d.password });
        d.busy = false;
        d.password = '';
        if (!r.ok) { d.error = this.problem(r); return; }
        this.$refs.dialog.close();
        if (d.mode === 'create') {
            this.fresh = { token: r.data.token, secret: r.data.hmac_secret, id: r.data.id };
            this.tokens = [{ id: r.data.id, name: r.data.name, token_prefix: r.data.token_prefix, active: true, last_used_at: null, created_at: r.data.created_at }, ...this.tokens];
            window.aegis?.announce('Token dibuat. Sudah terisi di langkah 3.');
        } else {
            if (this.fresh?.id === d.tokenId) this.fresh = null;
            this.tokens = this.tokens.map((t) => (t.id === d.tokenId ? { ...t, active: false } : t));
            window.aegis?.toast('Token dicabut. Collector yang memakainya tidak bisa mengirim lagi.');
        }
    },
    problem(r) {
        if (r.status === 422) return r.data.errors?.current_password || /password/i.test(r.data.message ?? '') ? 'Password salah.' : 'Permintaan ditolak. Periksa lagi isiannya.';
        if (r.status === 429) return 'Terlalu sering mencoba. Tunggu sebentar, lalu coba lagi.';
        if (r.status === 419) return 'Sesi sudah habis. Muat ulang halaman ini.';
        if (r.status >= 500) return 'Terjadi kesalahan di server AEGIS. Coba lagi sebentar lagi; kalau tetap gagal, minta pengelola AEGIS memeriksa log-nya.';
        return 'Gagal tersambung ke AEGIS. Periksa koneksimu, lalu coba lagi.';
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
