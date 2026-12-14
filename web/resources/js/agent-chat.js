// Live agent turns. A form submitted through run() is sent with `Accept: application/x-ndjson`;
// the server answers with one JSON event per line while the agent works (deciding, running a
// tool, each harness step, checking the answer), and the page shows them as they arrive. When
// the browser cannot stream, the form is submitted normally and the page waits as before.
// The team's OWN-04 scan refusal, in Indonesian while the turn is live (the saved tool log uses
// App\Support\ScanRefusal, which adds the Verifikasi link).
function scanRefusal(label) {
    const m = /Server `([^`]+)` is unverified/.exec(label || '');
    if (m) return `Tidak dijalankan: server ${m[1]} belum diverifikasi, jadi AEGIS hanya boleh membaca log-nya.`;
    const t = /Target `([^`]+)` does not belong to a verified server/.exec(label || '');
    if (t) return `Tidak dijalankan: ${t[1]} bukan server terverifikasi di akunmu.`;
    return null;
}

export default () => ({
    busy: false,
    sent: false,
    invalid: false,
    steps: [],
    error: null,
    pending: '',
    status: 'Asisten sedang bekerja.',
    lastSent: null,
    retryUrl: null,
    clock: null,
    quietSince: 0,

    // Open a chat at its newest message, not its oldest. A #hash in the URL (e.g. #latest after
    // sending) is left to the browser.
    init() {
        // Sent from "Tanya AI" on another page: send it now, and drop the question from the
        // address so a reload or Back does not send it twice.
        if (this.$root.hasAttribute('data-autosend')) {
            history.replaceState(null, '', location.pathname);
            this.$nextTick(() => { if (this.$refs.input?.value.trim()) this.run(this.$refs.input.form); });
            return;
        }
        if (location.hash) return;
        this.$nextTick(() => {
            const scroller = this.$root.querySelector('.chat-scroll');
            if (scroller) scroller.scrollTop = scroller.scrollHeight;
        });
    },
    // Send a question again, e.g. after the AI server did not answer.
    resend(text) {
        if (!this.$refs.input || this.busy) return;
        this.$refs.input.value = text;
        this.invalid = false;
        this.run(this.$refs.input.form);
    },

    // Keep the elapsed-time label current while a turn runs (text only, no animation). When no
    // event has arrived for a while, say so, so a slow model or scan does not look like a hang.
    startClock() {
        const began = Date.now();
        this.quietSince = began;
        const tick = () => {
            const mains = this.steps.filter((s) => s.kind === 'main').length;
            const quiet = (Date.now() - this.quietSince) / 1000;
            const note = quiet >= 90 ? ' · masih menunggu, model AI atau scan yang lambat bisa makan beberapa menit'
                : quiet >= 20 ? ' · masih bekerja, tidak ada yang salah' : '';
            this.status = `Langkah ${Math.max(1, mains)} · ${Math.round((Date.now() - began) / 1000)}s${note}`;
        };
        tick();
        this.clock = setInterval(tick, 1000);
    },
    stop(state) {
        clearInterval(this.clock);
        this.busy = false;
        window.aegis?.agent('idle');
        if (state === 'error') window.aegis?.announce('Asisten tidak bisa menyelesaikan. ' + (this.error || ''));
    },
    // Resend the last turn as it was sent: the message box was cleared when it went out.
    retry() { if (this.lastSent) this.run(this.lastSent.form, this.lastSent.body); },
    // Keep the newest step in view; the sticky composer covers the bottom of the page.
    follow() {
        this.$nextTick(() => this.$refs.live?.scrollIntoView({ block: 'end', behavior: 'smooth' }));
    },

    async run(form, resend = null) {
        if (this.busy) return;
        if (!resend && form.content && form.content.value.trim().length < 2) {
            this.invalid = true;
            form.content.focus();
            return;
        }
        this.invalid = false;
        if (!window.fetch || !window.ReadableStream || !window.TextDecoder) {
            this.busy = true;
            form.submit();
            return;
        }
        const body = resend || new FormData(form);
        // A retry after a new chat was created goes to that chat, so it is not created twice.
        const url = (resend && this.retryUrl) || form.action;
        this.retryUrl = null;
        this.lastSent = { form, body };
        // Show the question in the thread at once; approve/decline forms carry no text of their own.
        this.pending = body.get('content') || '';
        if (form.content) {
            form.content.value = '';
            form.content.style.height = '';
        }
        this.busy = true;
        this.steps = [];
        this.error = null;
        window.aegis?.agent('busy');
        window.aegis?.announce('Asisten sedang bekerja.');
        this.startClock();
        this.follow();
        try {
            const res = await fetch(url, {
                method: 'POST',
                body,
                headers: { Accept: 'application/x-ndjson' },
            });
            if (!res.body || !(res.headers.get('content-type') || '').includes('ndjson')) {
                window.location.assign(res.url || window.location.href);
                return;
            }
            const reader = res.body.getReader();
            const decoder = new TextDecoder();
            let buffer = '';
            for (;;) {
                const { done, value } = await reader.read();
                if (done) break;
                buffer += decoder.decode(value, { stream: true });
                let newline;
                while ((newline = buffer.indexOf('\n')) >= 0) {
                    const line = buffer.slice(0, newline).trim();
                    buffer = buffer.slice(newline + 1);
                    if (line) this.handle(JSON.parse(line));
                }
            }
        } catch (e) {
            this.error = 'Koneksi terputus saat asisten bekerja. Pesanmu tetap tersimpan. Coba lagi, atau muat ulang halaman untuk melihat apakah sudah selesai.';
            this.stop('error');
        }
    },

    handle(event) {
        this.quietSince = Date.now();
        if (event.type === 'started') {
            this.retryUrl = event.message_url || null;
            return;
        }
        if (event.type === 'done') {
            this.steps.forEach((s) => { if (s.state === 'active') s.state = 'done'; });
            clearInterval(this.clock);
            this.sent = true;
            window.aegis?.announce('Jawaban siap.');
            setTimeout(() => window.location.assign(event.url), 350);
            return;
        }
        if (event.type === 'error') {
            this.error = event.message;
            this.stop('error');
            return;
        }
        if (!event.label) return;
        if (event.type === 'tool_finished') {
            const step = [...this.steps].reverse().find((s) => s.tool === event.tool && s.state === 'active');
            if (step) {
                step.state = event.ok ? 'done' : 'failed';
                step.result = scanRefusal(event.label) ?? event.label;
            }
            this.steps.forEach((s) => { if (s.kind === 'sub' && s.state === 'active') s.state = 'done'; });
            return;
        }
        const kind = event.type === 'harness' ? 'sub' : 'main';
        const last = this.steps[this.steps.length - 1];
        if (last && last.label === event.label) {
            last.count += 1;
            return;
        }
        // A new step finishes the previous one at the same level; a harness step never closes the
        // tool call it belongs to.
        this.steps.forEach((s) => {
            if (s.state === 'active' && (s.kind === kind || kind === 'main') && !(kind === 'sub' && s.tool)) s.state = 'done';
            if (kind === 'main' && s.state === 'active') s.state = 'done';
        });
        this.steps.push({ label: event.label, kind, tool: event.tool || null, state: 'active', result: null, count: 1 });
        this.follow();
    },
});
